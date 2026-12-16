import { sendViaResend } from "../_shared/resend.ts";
import { requireVerifiedCaller } from "../_shared/authGuard.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
};

// Sends ticket-related emails. Called internally after ticket events.
// Body: { kind: "ticket_created" | "ticket_reply" | "ticket_status", ticket_id }
Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 200, headers: corsHeaders });
  }

  try {
    const auth = await requireVerifiedCaller({ req, corsHeaders });
    if (!auth.ok) return auth.response;

    const body = await req.json();
    const kind = body?.kind as string;
    const ticketId = body?.ticket_id as string;
    if (!kind || !ticketId) {
      return new Response(JSON.stringify({ sent: false, error: "kind and ticket_id are required" }), {
        status: 400,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    const resendKey = Deno.env.get("RESEND_API_KEY");
    if (!resendKey) {
      return new Response(JSON.stringify({ sent: false, error: "RESEND_API_KEY not configured" }), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    const admin = auth.adminClient;

    const { data: ticket, error: ticketError } = await admin
      .from("support_tickets")
      .select("ticket_id, subject, status, priority, category, description, user_id, admin_response, created_at")
      .eq("id", ticketId)
      .maybeSingle();
    if (ticketError) throw ticketError;
    const t = ticket as {
      ticket_id: string; subject: string; status: string; priority: string;
      category: string; description: string; user_id: string;
      admin_response: string | null; created_at: string;
    } | null;
    if (!t) {
      return new Response(JSON.stringify({ sent: false, error: "Ticket not found" }), {
        status: 404,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    if (t.user_id !== auth.caller.id && auth.caller.role !== "admin") {
      return new Response(JSON.stringify({ sent: false, error: "Forbidden" }), {
        status: 403,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // Customer email from their profile; admin mailbox is a fixed support address
    const { data: profile } = await admin
      .from("profiles")
      .select("email, full_name, role")
      .eq("id", t.user_id)
      .maybeSingle();
    const customerEmail = (profile as { email: string } | null)?.email ?? null;
    const SUPPORT_INBOX = Deno.env.get("SUPPORT_INBOX_EMAIL") ?? "info@domainpulses.com";

    let to: string[] = [];
    let subject = "";
    let html = "";

    if (kind === "ticket_created") {
      to = [SUPPORT_INBOX];
      if (customerEmail) to.push(customerEmail);
      subject = `[Ticket ${t.ticket_id}] ${t.subject}`;
      html = `<div style="font-family:sans-serif;max-width:560px;margin:0 auto;padding:24px">
        <h2 style="color:#0f172a">Support ticket received — ${t.ticket_id}</h2>
        <p style="color:#334155;font-size:14px">Subject: <strong>${t.subject}</strong></p>
        <p style="color:#334155;font-size:14px">Priority: ${t.priority} &middot; Category: ${t.category} &middot; Status: ${t.status}</p>
        <p style="color:#334155;font-size:14px">${t.description}</p>
        <p style="color:#64748b;font-size:12px">We will respond at this address. Reference your ticket ID ${t.ticket_id} in any reply.</p>
      </div>`;
    } else if (kind === "ticket_reply" || kind === "ticket_status") {
      if (!customerEmail) {
        return new Response(JSON.stringify({ sent: false, error: "Ticket owner has no email" }), {
          status: 200,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }
      to = [customerEmail];
      subject = kind === "ticket_reply"
        ? `[Ticket ${t.ticket_id}] New response — ${t.subject}`
        : `[Ticket ${t.ticket_id}] Status updated to ${t.status}`;
      html = `<div style="font-family:sans-serif;max-width:560px;margin:0 auto;padding:24px">
        <h2 style="color:#0f172a">Ticket ${t.ticket_id} — ${kind === "ticket_reply" ? "new response" : `status: ${t.status}`}</h2>
        ${kind === "ticket_reply" && t.admin_response ? `<p style="color:#334155;font-size:14px">${t.admin_response}</p>` : ""}
        <p style="color:#64748b;font-size:12px">Subject: ${t.subject} &middot; Current status: ${t.status}</p>
      </div>`;
    } else {
      return new Response(JSON.stringify({ sent: false, error: `Unknown kind: ${kind}` }), {
        status: 400,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    const sendRes = await sendViaResend({
      to,
      subject,
      html,
    });

    if (!sendRes.accepted) {
      return new Response(
        JSON.stringify({
          sent: false,
          delivery_status: sendRes.status,
          sender_email: sendRes.fromEmail,
          permanent_failure: sendRes.permanentFailure,
          error: sendRes.error,
        }),
        {
          status: 200,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        },
      );
    }

    return new Response(
      JSON.stringify({
        sent: true,
        delivery_status: sendRes.status,
        sender_email: sendRes.fromEmail,
        to,
        message_id: sendRes.messageId,
        error: null,
      }),
      {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      },
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    return new Response(JSON.stringify({ sent: false, error: message }), {
      status: 500,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }
});
