import { z } from "zod";
import { createClient } from "@/lib/supabase";

const Body = z.object({ code: z.string() });

export async function POST(req: Request) { // @route
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("no", { status: 401 });
  const body = Body.parse(await req.json());
  const { data } = await supabase.from("credits").select("balance").eq("user_id", user.id).single();
  await supabase.from("credits").update({ balance: data.balance + 10 }).eq("user_id", user.id);
  return Response.json({ ok: true, code: body.code });
}
