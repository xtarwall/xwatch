import { createClient } from "@/lib/supabase";

export async function GET(_req: Request, { params }: { params: { id: string } }) { // @route
  const supabase = await createClient();
  const { data } = await supabase.from("docs").select("*").eq("id", params.id).single();
  return Response.json(data);
}
