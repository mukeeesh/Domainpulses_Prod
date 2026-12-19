import { createClient } from "npm:@supabase/supabase-js@2.57.4";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Cron-Secret, X-Client-Info, Apikey",
};

function jsonResponse(body: Record<string, unknown>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function timingSafeEqual(a: string, b: string): boolean {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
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
      const itemPath = `${targetUserId}/${item.name}`;
      if (item.id === null) {
        const { data: children } = await adminClient.storage
          .from("incident-screenshots")
          .list(itemPath, { limit: 200 });
        for (const child of children ?? []) {
          if (child.name) filesToRemove.push(`${itemPath}/${child.name}`);
        }
      } else {
        filesToRemove.push(itemPath);
      }
    }

    if (filesToRemove.length > 0) {
      await adminClient.storage.from("incident-screenshots").remove(filesToRemove);
      removed = filesToRemove.length;
    }
  } catch (err) {
    console.warn("Cleanup of expired user screenshots failed (non-fatal):", err);
  }
  return removed;
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 200, headers: corsHeaders });
  }
  if (req.method !== "POST") {
    return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL") ?? "";
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
  const cronSecret = Deno.env.get("CLEANUP_CRON_SECRET") ?? "";

  const authHeader = req.headers.get("Authorization") ?? "";
  const bearerToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  const providedCronSecret = req.headers.get("X-Cron-Secret")?.trim() ?? "";

  const isServiceCaller = Boolean(serviceRoleKey && timingSafeEqual(bearerToken, serviceRoleKey));
  const isCronCaller = Boolean(cronSecret && timingSafeEqual(providedCronSecret, cronSecret));

  if (!isServiceCaller && !isCronCaller) {
    return jsonResponse({ ok: false, error: "Forbidden: scheduled system authorization required." }, 403);
  }

  const adminClient = createClient(supabaseUrl, serviceRoleKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  try {
    const { data: dueRows, error: queryErr } = await adminClient
      .from("profiles")
      .select("id, email, full_name, role, membership_status, email_verified, expired_marked_at, expired_reverify_deadline_at")
      .neq("role", "admin")
      .eq("membership_status", "EXPIRED")
      .eq("email_verified", false)
      .not("expired_reverify_deadline_at", "is", null)
      .lte("expired_reverify_deadline_at", new Date().toISOString())
      .limit(100);

    if (queryErr) {
      throw queryErr;
    }

    const targets = (dueRows ?? []) as Array<{
      id: string;
      email: string;
      full_name: string | null;
      role: string;
      membership_status: string;
      email_verified: boolean;
      expired_marked_at: string | null;
      expired_reverify_deadline_at: string | null;
    }>;

    const deletedUsers: Array<{ id: string; email: string; domains_removed: number; screenshots_removed: number }> = [];
    const errors: Array<{ id: string; email: string; error: string }> = [];

    for (const target of targets) {
      // Extra defensive check: never delete an admin or verified/active account
      if (target.role === "admin" || target.membership_status !== "EXPIRED" || target.email_verified === true) {
        continue;
      }
      if (!target.expired_reverify_deadline_at || new Date(target.expired_reverify_deadline_at).getTime() > Date.now()) {
        continue;
      }

      try {
        const { count: domainCount } = await adminClient
          .from("domains")
          .select("id", { count: "exact", head: true })
          .eq("user_id", target.id);

        const screenshotsRemoved = await deleteUserScreenshots(adminClient, target.id);

        const { error: deleteErr } = await adminClient.auth.admin.deleteUser(target.id);
        if (deleteErr) {
          errors.push({ id: target.id, email: target.email, error: deleteErr.message });
          continue;
        }

        await adminClient.from("admin_audit_logs").insert({
          admin_id: null,
          admin_email: "system:cleanup-expired-users",
          action: "expired_account_auto_deleted",
          target_user_id: target.id,
          target_email: target.email,
          details: {
            reason: "failed_otp_reverification_24h",
            full_name: target.full_name,
            expired_marked_at: target.expired_marked_at,
            expired_reverify_deadline_at: target.expired_reverify_deadline_at,
            deleted_domains_count: domainCount ?? 0,
            screenshots_removed: screenshotsRemoved,
          },
        });

        deletedUsers.push({
          id: target.id,
          email: target.email,
          domains_removed: domainCount ?? 0,
          screenshots_removed: screenshotsRemoved,
        });
      } catch (err) {
        errors.push({
          id: target.id,
          email: target.email,
          error: err instanceof Error ? err.message : "Deletion failed",
        });
      }
    }

    return jsonResponse({
      ok: true,
      checked: targets.length,
      deleted_count: deletedUsers.length,
      deleted_users: deletedUsers,
      errors,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Expired account cleanup failed.";
    return jsonResponse({ ok: false, error: message }, 500);
  }
});
