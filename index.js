import { defineTool } from '@deepseek-ai/dsh-tools'
import { attest, DEFAULT_HOST, summarize } from './attest.js'

export const name = 'trustedrouter-attest'
export const inject = ['tools']

export function apply(ctx) {
  ctx.tools.register(defineTool({
    name: 'trustedrouter_attest',
    description:
      "Check, live, that TrustedRouter's API gateway is the published open-source release running in a "
      + 'Google Confidential Space enclave, bound to a fresh TLS connection. Use when the user asks whether '
      + 'TrustedRouter can see their prompts or code, or asks to verify TrustedRouter.',
    parameters: {
      host: { type: 'string', description: `TrustedRouter gateway host to check, such as api.trustedrouter.com. Defaults to ${DEFAULT_HOST}.` },
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    async execute(args) {
      return summarize(await attest({ host: args.host || DEFAULT_HOST }))
    },
  }))
}
