import { createClient } from "npm:@supabase/supabase-js@2.57.4";
import { assertUserEmailVerified } from "../_shared/authGuard.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
};

function jsonResponse(body: Record<string, unknown>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

async function verifyCallerUser(
  supabaseUrl: string,
  adminClient: ReturnType<typeof createClient>,
  anonKey: string,
  token: string,
): Promise<{ id: string; email: string | null } | null> {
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

async function deleteUserScreenshots(
  adminClient: ReturnType<typeof createClient>,
  targetUserId: string,
): Promise<number> {
  let removed = 0;
  try {
    const { data: folders, error } = await adminClient.storage
      .from("incident-screenshots")
      .list(targetUserId, { limit: 200 });
    if (error || !folders || folders.length === 0) return 0;

    const filesToRemove: string[] = [];
    for (const item of folders) {
      const path = `${targetUserId}/${item.name}`;
      if (item.id === null) {
        // Subfolder (e.g. incident_ref)
        const { data: children } = await adminClient.storage
          .from("incident-screenshots")
          .list(path, { limit: 200 });
        for (const child of children ?? []) {
          if (child.name) filesToRemove.push(`${path}/${child.name}`);
        }
      } else {
        filesToRemove.push(path);
      }
    }

    if (filesToRemove.length > 0) {
      await adminClient.storage.from("incident-screenshots").remove(filesToRemove);
      removed = filesToRemove.length;
    }
  } catch (err) {
    console.warn("Cleanup of target user screenshots failed (non-fatal):", err);
  }
  return removed;
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 200, headers: corsHeaders });
  }
  if (req.method !== "POST") {
    return jsonResponse({ deleted: false, error: "Method not allowed" }, 405);
  }

  try {
    const authHeader = req.headers.get("Authorization") ?? "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    if (!token) {
      return jsonResponse({ deleted: false, error: "Authentication required." }, 401);
    }

    const supabaseUrl = Deno.env.get("SUPABASE_URL") ?? "";
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
    const anonKey = req.headers.get("apikey")?.trim() || Deno.env.get("SUPABASE_ANON_KEY") || "";
    const adminClient = createClient(supabaseUrl, serviceRoleKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });

    const caller = await verifyCallerUser(supabaseUrl, adminClient, anonKey, token);
    if (!caller) {
      return jsonResponse({ deleted: false, error: "Invalid or expired session." }, 401);
    }

    const unverifiedResp = await assertUserEmailVerified(adminClient, caller.id, corsHeaders);
    if (unverifiedResp) return unverifiedResp;

    const { data: callerProfile, error: callerProfErr } = await adminClient
      .from("profiles")
      .select("id, email, role")
      .eq("id", caller.id)
      .maybeSingle();

    if (callerProfErr) throw callerProfErr;
    const callerRole = (callerProfile as { role?: string; email?: string } | null)?.role;
    const callerEmail = (callerProfile as { email?: string } | null)?.email ?? caller.email;

    if (callerRole !== "admin") {
      return jsonResponse({ deleted: false, error: "Forbidden: administrator privileges required." }, 403);
    }

    const body = await req.json() as { target_user_id?: unknown };
    const targetUserId = typeof body?.target_user_id === "string" ? body.target_user_id.trim() : "";
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(targetUserId)) {
      return jsonResponse({ deleted: false, error: "Valid target_user_id is required." }, 400);
    }

    if (targetUserId === caller.id) {
      return jsonResponse({ deleted: false, error: "Administrators cannot delete their own account." }, 400);
    }

    const { data: targetProfile, error: targetErr } = await adminClient
      .from("profiles")
      .select("id, email, full_name, role, membership_status, created_at")
      .eq("id", targetUserId)
      .maybeSingle();

    if (targetErr) throw targetErr;
    if (!targetProfile) {
      return jsonResponse({ deleted: false, error: "User account not found." }, 404);
    }

    const target = targetProfile as {
      id: string;
      email: string;
      full_name: string | null;
      role: string;
      membership_status: string;
      created_at: string;
    };

    if (target.role === "admin") {
      const { count: adminCount, error: countErr } = await adminClient
        .from("profiles")
        .select("id", { count: "exact", head: true })
        .eq("role", "admin");
      if (countErr) throw countErr;
      if ((adminCount ?? 0) <= 1) {
        return jsonResponse({ deleted: false, error: "Cannot delete the last active administrator account." }, 409);
      }
    }

    // Count target user's domains for the audit summary before cascade deletion
    const { count: domainCount } = await adminClient
      .from("domains")
      .select("id", { count: "exact", head: true })
      .eq("user_id", targetUserId);

    // Clean up target user's private screenshot files without touching shared/other-user data
    const screenshotsRemoved = await deleteUserScreenshots(adminClient, targetUserId);

    // Delete the auth user; foreign keys cascade strictly to target_user_id records
    const { error: deleteErr } = await adminClient.auth.admin.deleteUser(targetUserId);
    if (deleteErr) {
      return jsonResponse(
        { deleted: false, error: `Failed to delete user: ${deleteErr.message}` },
        500,
      );
    }

    await adminClient.from("admin_audit_logs").insert({
      admin_id: caller.id,
      admin_email: callerEmail,
      action: "user_deleted",
      target_user_id: targetUserId,
      target_email: target.email,
      details: {
        full_name: target.full_name,
        role: target.role,
        membership_status: target.membership_status,
        account_created_at: target.created_at,
        deleted_domains_count: domainCount ?? 0,
        screenshots_removed: screenshotsRemoved,
      },
    });

    return jsonResponse({
      deleted: true,
      user_id: targetUserId,
      email: target.email,
      deleted_domains_count: domainCount ?? 0,
      screenshots_removed: screenshotsRemoved,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Failed to delete user account.";
    return jsonResponse({ deleted: false, error: message }, 500);
  }
});
