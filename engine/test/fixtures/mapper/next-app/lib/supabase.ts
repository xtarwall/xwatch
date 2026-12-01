import { createServerClient } from "@supabase/ssr";
export async function createClient() { return createServerClient(process.env.URL!, process.env.ANON!, { cookies: {} as never }); }
