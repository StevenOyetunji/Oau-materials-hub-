// Supabase Edge Function: paystack-initialize
// Deploy with: supabase functions deploy paystack-initialize
// Required secrets: PAYSTACK_SECRET_KEY, SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY

import { serve } from "https://deno.land/std@0.224.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const PLANS: Record<string, { amountKobo: number; durationDays: number }> = {
  semester_pass: { amountKobo: 100000, durationDays: 180 }, // ₦1,000
  session_pass: { amountKobo: 180000, durationDays: 365 },  // ₦1,800
};

serve(async (req) => {
  try {
    const authHeader = req.headers.get("Authorization");
    if (!authHeader) {
      return new Response(JSON.stringify({ error: "Missing Authorization header" }), { status: 401 });
    }

    const supabaseUser = createClient(
      Deno.env.get("SUPABASE_URL")!,
      Deno.env.get("SUPABASE_ANON_KEY")!,
      { global: { headers: { Authorization: authHeader } } }
    );

    const { data: { user }, error: userError } = await supabaseUser.auth.getUser();
    if (userError || !user) {
      return new Response(JSON.stringify({ error: "Unauthorized" }), { status: 401 });
    }

    const { plan_id } = await req.json();
    const plan = PLANS[plan_id] ?? PLANS.semester_pass;
    const reference = `OAU-${user.id.slice(0, 8)}-${Date.now()}`;

    const paystackSecret = Deno.env.get("PAYSTACK_SECRET_KEY")!;
    const initRes = await fetch("https://api.paystack.co/transaction/initialize", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${paystackSecret}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        email: user.email,
        amount: plan.amountKobo,
        currency: "NGN",
        reference,
        metadata: {
          user_id: user.id,
          plan_id,
          duration_days: plan.durationDays,
        },
      }),
    });

    const initJson = await initRes.json();
    if (!initRes.ok || !initJson.status) {
      return new Response(JSON.stringify({ error: initJson.message ?? "Paystack init failed" }), { status: 400 });
    }

    const supabaseAdmin = createClient(
      Deno.env.get("SUPABASE_URL")!,
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!
    );

    await supabaseAdmin.from("subscription_transactions").insert({
      user_id: user.id,
      paystack_reference: initJson.data.reference,
      amount_kobo: plan.amountKobo,
      currency: "NGN",
      status: "pending",
    });

    return new Response(
      JSON.stringify({
        access_code: initJson.data.access_code,
        reference: initJson.data.reference,
        amount_kobo: plan.amountKobo,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  } catch (err) {
    return new Response(JSON.stringify({ error: String(err) }), { status: 500 });
  }
});
