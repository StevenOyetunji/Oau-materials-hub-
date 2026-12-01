// Supabase Edge Function: paystack-verify
// Deploy with: supabase functions deploy paystack-verify
// Required secrets: PAYSTACK_SECRET_KEY, SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY

import { serve } from "https://deno.land/std@0.224.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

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

    const { reference } = await req.json();
    if (!reference) {
      return new Response(JSON.stringify({ error: "Missing transaction reference" }), { status: 400 });
    }

    const paystackSecret = Deno.env.get("PAYSTACK_SECRET_KEY")!;
    const verifyRes = await fetch(`https://api.paystack.co/transaction/verify/${encodeURIComponent(reference)}`, {
      headers: { Authorization: `Bearer ${paystackSecret}` },
    });

    const verifyJson = await verifyRes.json();
    if (!verifyRes.ok || !verifyJson.status || verifyJson.data?.status !== "success") {
      return new Response(
        JSON.stringify({ error: "Transaction verification failed or not completed" }),
        { status: 402 }
      );
    }

    const amountKobo = Number(verifyJson.data.amount ?? 0);
    const currency = verifyJson.data.currency;
    const durationDays = Number(verifyJson.data.metadata?.duration_days ?? 180);
    const metadataUserId = verifyJson.data.metadata?.user_id;

    if (metadataUserId && metadataUserId !== user.id) {
      return new Response(JSON.stringify({ error: "Payment reference does not belong to this user" }), { status: 403 });
    }

    if (currency !== "NGN" || amountKobo < 100000) {
      return new Response(JSON.stringify({ error: "Invalid payment amount or currency" }), { status: 400 });
    }

    const supabaseAdmin = createClient(
      Deno.env.get("SUPABASE_URL")!,
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!
    );

    const { error: rpcError } = await supabaseAdmin.rpc("activate_paystack_subscription", {
      p_user_id: user.id,
      p_paystack_ref: reference,
      p_amount_kobo: amountKobo,
      p_duration_days: durationDays,
    });

    if (rpcError) {
      return new Response(JSON.stringify({ error: rpcError.message }), { status: 500 });
    }

    return new Response(
      JSON.stringify({ verified: true, is_subscribed: true, reference }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  } catch (err) {
    return new Response(JSON.stringify({ error: String(err) }), { status: 500 });
  }
});
