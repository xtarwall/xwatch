Draft, not built or tested. To build the Smithery bundle: `npm ci --omit=dev && npm run build`, copy `mcpb/manifest.json`,
`dist/` and `node_modules/` into one folder, zip it as `xwatch.mcpb` (or use Anthropic's `mcpb pack`), check that
`node dist/bin/dh.js mcp` starts from inside it, then `smithery mcp publish ./xwatch.mcpb -n xtarwall/xwatch`.
