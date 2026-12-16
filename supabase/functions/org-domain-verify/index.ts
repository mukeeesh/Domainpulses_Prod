import { requireVerifiedCaller } from "../_shared/authGuard.ts";
import { buildCorsHeaders, isJsonContentType, isOriginAllowed } from "../_shared/cors.ts";
import {
  buildOrgVerificationChallenge,
  normalizeOrganizationDomain,
  verifyOrgTxtChallenge,
} from "../_shared/orgVerification.ts";

function json(body: Record<string, unknown>, corsHeaders: Record<string, string>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

Deno.serve(async (req: Request) => {
  const corsHeaders = buildCorsHeaders(req);
  if (!isOriginAllowed(req.headers.get("Origin"))) {
    return json({ error: "Origin not allowed." }, corsHeaders, 403);
  }
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, corsHeaders, 405);
  if (!isJsonContentType(req)) return json({ error: "Content-Type must be application/json." }, corsHeaders, 415);

  try {
    const auth = await requireVerifiedCaller({ req, corsHeaders });
    if (!auth.ok) return auth.response;

    const { caller, adminClient } = auth;
    const body = (await req.json().catch(() => ({}))) as Record<string, unknown>;
    const action = typeof body.action === "string" ? body.action.trim() : "status";

    if (action === "status") {
      const { data: profileRow } = await adminClient
        .from("profiles")
        .select("email_verified, org_domain, org_domain_verified, org_domain_verified_at, org_verification_status")
        .eq("id", caller.id)
        .maybeSingle();

      const { data: challenges } = await adminClient
        .from("organization_domain_verifications")
        .select("id, domain, txt_host, txt_record_value, status, verified_at, last_checked_at, last_error, expires_at")
        .eq("user_id", caller.id)
        .order("updated_at", { ascending: false })
        .limit(5);

      return json({
        ok: true,
        profile: profileRow ?? null,
        challenges: challenges ?? [],
      }, corsHeaders);
    }

    if (action === "initiate") {
      const rawDomain = typeof body.domain === "string" ? body.domain : "";
      const domain = normalizeOrganizationDomain(rawDomain);
      if (!domain) {
        return json({ ok: false, error: "Enter a valid organization domain such as company.com." }, corsHeaders, 400);
      }

      const challenge = buildOrgVerificationChallenge(domain);
      const nowIso = new Date().toISOString();

      const { data: saved, error: upsertErr } = await adminClient
        .from("organization_domain_verifications")
        .upsert(
          {
            user_id: caller.id,
            domain: challenge.domain,
            txt_host: challenge.txtHost,
            txt_record_value: challenge.txtRecordValue,
            status: "PENDING",
            verified_at: null,
            last_checked_at: null,
            last_error: null,
            expires_at: challenge.expiresAtIso,
            updated_at: nowIso,
          },
          { onConflict: "user_id,domain" },
        )
        .select("id, domain, txt_host, txt_record_value, status, expires_at")
        .single();

      if (upsertErr) throw upsertErr;

      await adminClient
        .from("profiles")
        .update({
          org_domain: challenge.domain,
          org_domain_verified: false,
          org_domain_verified_at: null,
          org_verification_status: "PENDING",
          updated_at: nowIso,
        })
        .eq("id", caller.id);

      return json({
        ok: true,
        challenge: saved,
      }, corsHeaders);
    }

    if (action === "verify") {
      const rawDomain = typeof body.domain === "string" ? body.domain : "";
      const normalized = rawDomain ? normalizeOrganizationDomain(rawDomain) : null;

      let q = adminClient
        .from("organization_domain_verifications")
        .select("*")
        .eq("user_id", caller.id);
      if (normalized) {
        q = q.eq("domain", normalized);
      } else {
        q = q.order("updated_at", { ascending: false }).limit(1);
      }

      const { data: challengeRow, error: fetchErr } = await q.maybeSingle();
      if (fetchErr) throw fetchErr;
      if (!challengeRow) {
        return json({ ok: false, error: "No organization domain challenge found. Generate a TXT challenge first." }, corsHeaders, 404);
      }

      const ch = challengeRow as {
        id: string;
        domain: string;
        txt_host: string;
        txt_record_value: string;
        expires_at: string;
      };

      const check = await verifyOrgTxtChallenge({
        txtHost: ch.txt_host,
        expectedValue: ch.txt_record_value,
        expiresAt: ch.expires_at,
      });

      const nowIso = new Date().toISOString();
      if (!check.verified) {
        await adminClient
          .from("organization_domain_verifications")
          .update({
            status: check.error?.includes("expired") ? "EXPIRED" : "FAILED",
            last_checked_at: nowIso,
            last_error: check.error,
            updated_at: nowIso,
          })
          .eq("id", ch.id);

        return json(
          {
            ok: false,
            verified: false,
            domain: ch.domain,
            txt_host: ch.txt_host,
            error: check.error ?? "DNS TXT record verification failed.",
          },
          corsHeaders,
          400,
        );
      }

      await adminClient
        .from("organization_domain_verifications")
        .update({
          status: "VERIFIED",
          verified_at: nowIso,
          last_checked_at: nowIso,
          last_error: null,
          updated_at: nowIso,
        })
        .eq("id", ch.id);

      await adminClient
        .from("profiles")
        .update({
          org_domain: ch.domain,
          org_domain_verified: true,
          org_domain_verified_at: nowIso,
          org_verification_status: "VERIFIED",
          updated_at: nowIso,
        })
        .eq("id", caller.id);

      return json({
        ok: true,
        verified: true,
        domain: ch.domain,
        verified_at: nowIso,
      }, corsHeaders);
    }

    return json({ error: "Unsupported action." }, corsHeaders, 400);
  } catch {
    return json({ error: "Organization domain verification failed." }, corsHeaders, 500);
  }
});
