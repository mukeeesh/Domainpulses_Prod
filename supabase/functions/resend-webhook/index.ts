import { createClient } from "npm:@supabase/supabase-js@2.57.4";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, svix-id, svix-timestamp, svix-signature",
};

function jsonResponse(body: Record<string, unknown>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function decodeBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function encodeBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function timingSafeStringEquals(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function verifySvixSignature(params: {
  rawBody: string;
  svixId: string;
  svixTimestamp: string;
  svixSignature: string;
  secret: string;
}): Promise<{ ok: boolean; error?: string }> {
  const { rawBody, svixId, svixTimestamp, svixSignature, secret } = params;
  if (!svixId || !svixTimestamp || !svixSignature) {
    return { ok: false, error: "Missing required Svix signature headers." };
  }

  const tsNum = Number(svixTimestamp);
  if (!Number.isFinite(tsNum)) {
    return { ok: false, error: "Invalid svix-timestamp header." };
  }
  const ageSec = Math.abs(Math.floor(Date.now() / 1000) - tsNum);
  if (ageSec > 300) {
    return { ok: false, error: "Webhook timestamp outside 5-minute tolerance." };
  }

  const secretBase64 = secret.startsWith("whsec_") ? secret.slice(6) : secret;
  let keyBytes: Uint8Array;
  try {
    keyBytes = decodeBase64(secretBase64);
  } catch {
    return { ok: false, error: "Invalid RESEND_WEBHOOK_SECRET encoding." };
  }

  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signedContent = `${svixId}.${svixTimestamp}.${rawBody}`;
  const macBuf = await crypto.subtle.sign(
    "HMAC",
    cryptoKey,
    new TextEncoder().encode(signedContent),
  );
  const expectedSig = encodeBase64(new Uint8Array(macBuf));

  const signatures = svixSignature
    .split(" ")
    .map((part) => part.trim())
    .filter(Boolean);

  for (const part of signatures) {
    const [version, sig] = part.split(",", 2);
    if (version === "v1" && sig && timingSafeStringEquals(sig, expectedSig)) {
      return { ok: true };
    }
  }

  return { ok: false, error: "Webhook signature mismatch." };
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 200, headers: corsHeaders });
  }
  if (req.method !== "POST") {
    return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
  }

  const webhookSecret = Deno.env.get("RESEND_WEBHOOK_SECRET")?.trim() ?? "";
  if (!webhookSecret) {
    return jsonResponse({ ok: false, error: "RESEND_WEBHOOK_SECRET is not configured." }, 503);
  }

  const rawBody = await req.text();
  const svixId = req.headers.get("svix-id") ?? "";
  const svixTimestamp = req.headers.get("svix-timestamp") ?? "";
  const svixSignature = req.headers.get("svix-signature") ?? "";

  const verified = await verifySvixSignature({
    rawBody,
    svixId,
    svixTimestamp,
    svixSignature,
    secret: webhookSecret,
  });
  if (!verified.ok) {
    return jsonResponse({ ok: false, error: verified.error ?? "Invalid webhook signature" }, 401);
  }

  let event: {
    type?: string;
    created_at?: string;
    data?: {
      email_id?: string;
      to?: string[];
      from?: string;
      subject?: string;
      bounce?: { message?: string; type?: string };
      failed?: { reason?: string };
    };
  };
  try {
    event = JSON.parse(rawBody);
  } catch {
    return jsonResponse({ ok: false, error: "Invalid JSON payload" }, 400);
  }

  const eventType = String(event?.type ?? "").toLowerCase();
  const messageId = event?.data?.email_id?.trim() ?? "";
  if (!eventType || !messageId) {
    return jsonResponse({ ok: true, ignored: true, reason: "Non-email webhook event" });
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL") as string;
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") as string;
  const adminClient = createClient(supabaseUrl, serviceRoleKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  const nowIso = new Date().toISOString();
  const providerEventAt = event.created_at ?? nowIso;

  // Idempotency check: prevent duplicate webhook processing by svix-id
  const { data: existingWebhook } = await adminClient
    .from("resend_webhook_events")
    .select("svix_id")
    .eq("svix_id", svixId)
    .maybeSingle();
  if (existingWebhook) {
    return jsonResponse({ ok: true, duplicate: true, svix_id: svixId, event_type: eventType });
  }

  const { data: alertRow } = await adminClient
    .from("email_alerts")
    .select("id, user_id, domain_id, domain_name, incident_id, incident_ref, delivery_status")
    .eq("provider_message_id", messageId)
    .maybeSingle();

  const alert = alertRow as {
    id: string;
    user_id: string | null;
    domain_id: string | null;
    domain_name: string | null;
    incident_id: string | null;
    incident_ref: string | null;
    delivery_status: string;
  } | null;

  let nextStatus: string | null = null;
  let patch: Record<string, unknown> = {
    provider_response: event as unknown as Record<string, unknown>,
    provider_event_at: providerEventAt,
    last_attempt_at: nowIso,
  };
  const cfgPatch: Record<string, unknown> = {
    id: 1,
    webhook_configured: true,
    updated_at: nowIso,
  };

  if (eventType === "email.scheduled") {
    nextStatus = "queued";
    patch = {
      ...patch,
      delivery_status: "queued",
    };
  } else if (eventType === "email.sent") {
    nextStatus = "accepted";
    patch = {
      ...patch,
      delivery_status: "accepted",
      sent_ok: true,
      accepted_at: event.created_at ?? nowIso,
    };
    cfgPatch.last_accepted_at = event.created_at ?? nowIso;
  } else if (eventType === "email.delivered") {
    nextStatus = "delivered";
    patch = {
      ...patch,
      delivery_status: "delivered",
      sent_ok: true,
      delivered_at: event.created_at ?? nowIso,
      error: null,
      permanent_failure: false,
    };
    cfgPatch.last_delivered_at = event.created_at ?? nowIso;
    cfgPatch.last_error = null;
  } else if (eventType === "email.delivery_delayed") {
    nextStatus = "retry_scheduled";
    patch = {
      ...patch,
      delivery_status: "retry_scheduled",
      error: "Provider reported temporary delivery delay; automatic delivery retry scheduled by Resend.",
    };
  } else if (eventType === "email.bounced" || eventType === "email.complained") {
    const bounceMsg = event.data?.bounce?.message ?? `Email ${eventType === "email.complained" ? "marked as spam complaint" : "bounced"} by recipient mail server.`;
    nextStatus = "bounced";
    patch = {
      ...patch,
      delivery_status: "bounced",
      sent_ok: false,
      bounced_at: event.created_at ?? nowIso,
      permanent_failure: true,
      error: bounceMsg,
    };
    cfgPatch.last_failed_at = event.created_at ?? nowIso;
    cfgPatch.last_error = bounceMsg;
  } else if (eventType === "email.failed") {
    const failMsg = event.data?.failed?.reason ?? "Resend reported delivery failure.";
    nextStatus = "failed";
    patch = {
      ...patch,
      delivery_status: "failed",
      sent_ok: false,
      failed_at: event.created_at ?? nowIso,
      error: failMsg,
    };
    cfgPatch.last_failed_at = event.created_at ?? nowIso;
    cfgPatch.last_error = failMsg;
  }

  const { error: dedupInsertErr } = await adminClient
    .from("resend_webhook_events")
    .insert({
      svix_id: svixId,
      event_type: eventType,
      email_id: messageId,
      alert_id: alert?.id ?? null,
      provider_created_at: providerEventAt,
      payload: event as unknown as Record<string, unknown>,
      processed_at: nowIso,
    });
  if (dedupInsertErr?.code === "23505") {
    return jsonResponse({ ok: true, duplicate: true, svix_id: svixId, event_type: eventType });
  }

  if (alert && nextStatus) {
    // Do not downgrade an already confirmed delivered alert to accepted if webhooks arrive out of order
    if (!(alert.delivery_status === "delivered" && nextStatus === "accepted")) {
      await adminClient.from("email_alerts").update(patch).eq("id", alert.id);
    }

    if (alert.incident_id) {
      await adminClient
        .from("monitoring_incidents")
        .update({ email_notification_status: nextStatus, updated_at: nowIso })
        .eq("id", alert.incident_id);
    }

    if (alert.user_id && alert.domain_id) {
      await adminClient.from("incident_events").insert({
        user_id: alert.user_id,
        domain_id: alert.domain_id,
        domain_name: alert.domain_name ?? "account",
        incident_id: alert.incident_id,
        incident_ref: alert.incident_ref,
        event_type: `email_${nextStatus}`,
        title: `Email webhook: ${eventType} (${nextStatus.toUpperCase()})`,
        details: {
          svix_id: svixId,
          provider_message_id: messageId,
          webhook_event: eventType,
          provider_event_at: providerEventAt,
        },
      });
    }
  }

  await adminClient
    .from("email_provider_config")
    .upsert(cfgPatch, { onConflict: "id" });

  return jsonResponse({ ok: true, matched: Boolean(alert), event_type: eventType, status: nextStatus });
});
