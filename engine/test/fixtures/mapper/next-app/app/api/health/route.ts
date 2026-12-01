export function GET() { // @route
  return Response.json({ ok: true });
}
export function HEAD() { // @route
  return new Response(null);
}
