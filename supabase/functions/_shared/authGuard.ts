import { createClient, type SupabaseClient } from "npm:@supabase/supabase-js@2.57.4";

export interface VerifiedCaller {
  id: string;
  email: string | null;
  role: string;
  emailVerified: boolean;
}

export async function resolveAuthenticatedUser(
  supabaseUrl: string,
  adminClient: SupabaseClient,
  anonKey: string,
  token: string,
): Promise<{ id: string; email: string | null } | null> {
  if (!token) return null;
  try {
    const { data, error } = await adminClient.auth.getUser(token);
    if (!error && data?.user?.id) {
      return { id: data.user.id, email: data.user.email ?? null };
    }
  } catch { /* fall through */ }

  if (!anonKey) return null;
  try {
    const resp = await fetch(`${supabaseUrl}/auth/v1/user`, {
      headers: { apikey: anonKey, Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(5000),
    });
    if (!resp.ok) return null;
    const u = await resp.json() as { id?: unknown; email?: string | null };
    if (typeof u?.id === "string" && u.id) {
      return { id: u.id, email: u.email ?? null };
    }
  } catch { /* ignore */ }
  return null;
}

export async function assertUserEmailVerified(
  adminClient: SupabaseClient,
  userId: string,
  corsHeaders: Record<string, string>,
): Promise<Response | null> {
  const { data, error } = await adminClient
    .from("profiles")
    .select("email_verified")
    .eq("id", userId)
    .maybeSingle();

  if (error) {
    return new Response(
      JSON.stringify({ error: "Unable to verify account status." }),
      { status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" } },
    );
  }

  if ((data as { email_verified?: boolean } | null)?.email_verified !== true) {
    return new Response(
      JSON.stringify({
        error: "Email verification required before accessing this feature.",
        code: "EMAIL_VERIFICATION_REQUIRED",
      }),
      { status: 403, headers: { ...corsHeaders, "Content-Type": "application/json" } },
    );
  }

  return null;
}

export async function assertUserPermission(
  adminClient: SupabaseClient,
  userId: string,
  permissionColumn: "can_bulk_import" | "can_cve_scan" | "can_export_reports" | "can_brand_watch",
  corsHeaders: Record<string, string>,
): Promise<Response | null> {
  const { data, error } = await adminClient
    .from("profiles")
    .select(`role, ${permissionColumn}`)
    .eq("id", userId)
    .maybeSingle();

  if (error) {
    const code = (error as { code?: string }).code ?? "";
    const msg = (error.message ?? "").toLowerCase();
    // Gracefully skip if the permissions migration has not yet been applied
    if (code === "42703" || code === "PGRST204" || msg.includes("does not exist")) {
      return null;
    }
    return new Response(
      JSON.stringify({ error: "Unable to verify account permissions." }),
      { status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" } },
    );
  }

  const row = data as Record<string, unknown> | null;
  if (!row || row.role === "admin") return null;

  if (row[permissionColumn] === false) {
    return new Response(
      JSON.stringify({
        error: "This feature is not enabled for your account. Contact an administrator to request access.",
        code: "PERMISSION_DENIED",
      }),
      { status: 403, headers: { ...corsHeaders, "Content-Type": "application/json" } },
    );
  }

  return null;
}

/**
 * Verifies BOTH a valid JWT session AND backend email_verified=true status on profiles.
 * Returns either { caller } or { errorResponse } (401 or 403).
 */
export async function requireVerifiedCaller(params: {
  req: Request;
  corsHeaders: Record<string, string>;
  requireAdmin?: boolean;
}): Promise<
  | {
      ok: true;
      caller: VerifiedCaller;
      adminClient: SupabaseClient;
      supabaseUrl: string;
      serviceRoleKey: string;
      anonKey: string;
      token: string;
    }
  | { ok: false; response: Response }
> {
  const { req, corsHeaders, requireAdmin = false } = params;
  const jsonErr = (body: Record<string, unknown>, status: number) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });

  const authHeader = req.headers.get("Authorization") ?? "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  if (!token) {
    return { ok: false, response: jsonErr({ error: "Authentication required." }, 401) };
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL") ?? "";
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
  const anonKey = req.headers.get("apikey")?.trim() || Deno.env.get("SUPABASE_ANON_KEY") || "";
  const adminClient = createClient(supabaseUrl, serviceRoleKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  const user = await resolveAuthenticatedUser(supabaseUrl, adminClient, anonKey, token);
  if (!user) {
    return { ok: false, response: jsonErr({ error: "Invalid or expired session. Please sign in again." }, 401) };
  }

  const { data: profileRow, error: profileErr } = await adminClient
    .from("profiles")
    .select("role, email_verified")
    .eq("id", user.id)
    .maybeSingle();

  if (profileErr) {
    return { ok: false, response: jsonErr({ error: "Unable to verify account status." }, 500) };
  }

  const profile = profileRow as { role?: string; email_verified?: boolean } | null;
  if (!profile || profile.email_verified !== true) {
    return {
      ok: false,
      response: jsonErr(
        {
          error: "Email verification required before accessing this feature.",
          code: "EMAIL_VERIFICATION_REQUIRED",
        },
        403,
      ),
    };
  }

  const role = profile.role ?? "customer";
  if (requireAdmin && role !== "admin") {
    return {
      ok: false,
      response: jsonErr({ error: "Forbidden: administrator access required." }, 403),
    };
  }

  return {
    ok: true,
    caller: {
      id: user.id,
      email: user.email,
      role,
      emailVerified: true,
    },
    adminClient,
    supabaseUrl,
    serviceRoleKey,
    anonKey,
    token,
  };
}
