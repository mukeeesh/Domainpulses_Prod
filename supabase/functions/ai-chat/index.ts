import { requireVerifiedCaller } from "../_shared/authGuard.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
};

interface ChatMessage {
  role: "user" | "assistant";
  content: string;
}

// Rule-based answers for the support chatbot. Used directly when no AI key is
// configured, and as the fallback when the AI call fails.
const RULES: Array<{ match: RegExp; reply: string }> = [
  {
    match: /ssl|tls|certificate|https/i,
    reply:
      "SSL/TLS certificate data is collected automatically for every monitored domain. Open a domain, then the SSL/TLS section: you'll see validity (VALID / EXPIRED / INVALID / UNAVAILABLE), issuer, subject, issue and expiry dates, days remaining, subject alternative names, hostname match, and whether the certificate is self-signed. Click Refresh on the domain to re-scan immediately.",
  },
  {
    match: /reputation|malicious|suspicious|badge|blacklist/i,
    reply:
      "Every domain shows a reputation badge: CLEAN (green), MALICIOUS (red), SUSPICIOUS (orange), or UNKNOWN (grey). Click the badge to see the evidence — engine verdicts, categories, and scan dates. We never mark a domain malicious without verified engine evidence; insufficient data always shows UNKNOWN.",
  },
  {
    match: /parked/i,
    reply:
      "Parked domains are flagged with a PARKED badge. Click it to see why: parking name servers, for-sale page markers, or an empty redirect-only page, plus registrar and expiry info from the detection scan.",
  },
  {
    match: /alert|email|notif/i,
    reply:
      "Status-change alerts are emailed automatically when a monitored domain flips between UP and DOWN, with the domain, previous status, new status, and timestamp. Save your alert email under Settings — a confirmation email is sent on save. Impersonation findings appear in the dashboard without emails.",
  },
  {
    match: /add domain|monitor|bulk|import/i,
    reply:
      "Add domains using Add Single Domain in the dashboard toolbar (beside Refresh Selected) or paste multiple domains in the left panel. The full intelligence scan (WHOIS, DNS, SSL, reputation, parked check) starts automatically right after adding — no manual clicks needed.",
  },
  {
    match: /membership|plan|paid|free|expired|upgrade|billing|price|pricing/i,
    reply:
      "Accounts are FREE by default. Paid membership is verified manually by the admin — contact us via a support ticket or info@domainpulses.com and an admin will update your account. Your membership status shows in the account menu.",
  },
  {
    match: /ticket|support|help|contact|issue|problem|bug/i,
    reply:
      "Open a ticket from the Support Tickets page: subject, category, priority, description, optional attachment link. You'll get a unique ticket ID (DP-XXXXXX) and email confirmation; track replies in your ticket history. For urgent matters email info@domainpulses.com.",
  },
  {
    match: /uptime|down|offline|status|check/i,
    reply:
      "Each domain is checked every 30 minutes and on demand via Run Check Now or the per-domain refresh button. The dashboard shows current status, response time, last-checked time, and full check history per domain.",
  },
  {
    match: /login|password|sign ?in|sign ?up|account|auth/i,
    reply:
      "Sign up with your email on the login page, set a strong password, and verify the 6-digit OTP sent to your email address before accessing the dashboard. Forgot your password? Use 'Forgot password' on the login screen to receive a reset link.",
  },
];

function ruleReply(message: string): string {
  for (const rule of RULES) {
    if (rule.match.test(message)) return rule.reply;
  }
  return "I can help with domain monitoring, SSL/TLS details, reputation badges, parked domains, alerts, membership, and support tickets. Ask about any of those, or open a support ticket and our team will follow up by email.";
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 200, headers: corsHeaders });
  }

  try {
    const auth = await requireVerifiedCaller({ req, corsHeaders });
    if (!auth.ok) return auth.response;

    const body = await req.json();
    const messages = (body?.messages ?? []) as ChatMessage[];
    const lastUser = [...messages].reverse().find((m) => m.role === "user");
    if (!lastUser || !lastUser.content?.trim()) {
      return new Response(JSON.stringify({ error: "messages with at least one user message are required" }), {
        status: 400,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // Optional AI provider — used only when a key is configured server-side
    const aiKey = Deno.env.get("AI_API_KEY");
    if (aiKey) {
      const aiUrl = Deno.env.get("AI_API_URL") ?? "https://api.openai.com/v1/chat/completions";
      const aiModel = Deno.env.get("AI_API_MODEL") ?? "gpt-4o-mini";
      try {
        const aiResp = await fetch(aiUrl, {
          method: "POST",
          headers: { Authorization: `Bearer ${aiKey}`, "Content-Type": "application/json" },
          body: JSON.stringify({
            model: aiModel,
            messages: [
              {
                role: "system",
                content:
                  "You are the DomainPulses support assistant. DomainPulses is a domain monitoring dashboard: uptime checks every 30 minutes, SSL/TLS certificate intelligence, domain reputation badges (CLEAN/MALICIOUS/SUSPICIOUS/UNKNOWN), parked-domain detection, brand impersonation detection, email alerts on UP/DOWN status changes, and a support ticket system (info@domainpulses.com). Membership is FREE by default; paid membership is verified manually by an admin — there is no self-serve billing. Answer concisely and, when relevant, guide users to open a support ticket.",
              },
              ...messages.slice(-10),
            ],
            max_tokens: 400,
            temperature: 0.3,
          }),
          signal: AbortSignal.timeout(20000),
        });
        if (aiResp.ok) {
          const data = await aiResp.json();
          const reply = data?.choices?.[0]?.message?.content;
          if (typeof reply === "string" && reply.trim()) {
            return new Response(JSON.stringify({ reply: reply.trim(), source: "ai" }), {
              status: 200,
              headers: { ...corsHeaders, "Content-Type": "application/json" },
            });
          }
        }
        // Non-OK or malformed → fall through to rules
      } catch {
        // fall through to rules
      }
    }

    return new Response(JSON.stringify({ reply: ruleReply(lastUser.content), source: "rules" }), {
      status: 200,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    return new Response(JSON.stringify({ error: message }), {
      status: 500,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }
});
