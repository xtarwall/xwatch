import OpenAI from "openai";
const openai = new OpenAI();

export const POST = async (req: Request) => { // @route
  const { prompt } = await req.json();
  const out = await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [{ role: "user", content: prompt }] });
  return Response.json(out);
};
