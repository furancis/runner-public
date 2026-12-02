# Existing Defensive Work and External Records

Issa Sabah (@furancis). Records checked on 2 December 2026.

## Upstream Engineering Contribution

My original [Hermes Agent proposal #57516](https://github.com/NousResearch/hermes-agent/pull/57516), opened on 3 July 2026, addressed queued prompts being lost, resurfacing, or submitted across desktop windows. That proposal was closed without merging.

The later [PR #123250](https://github.com/NousResearch/hermes-agent/pull/123250), by another contributor, explicitly credits the design from my proposal and includes co-author trailers. Its fixes apply queue mutations to current storage and serialise cross-window queue drains. The associated [issue #123249](https://github.com/NousResearch/hermes-agent/issues/123249) describes lost and duplicate prompt execution.

[PR #128463](https://github.com/NousResearch/hermes-agent/pull/128463) then incorporated those changes with attribution retained and was merged on 29 September 2026. Its merged commit is `8205b8dd9c27c92f786addadc4301de721680920`. This is independent, dated evidence that my engineering approach contributed to an upstream fix. It does not mean my original PR was merged, that I authored every later change, or that the project classified it as a security vulnerability.

The earlier [PR #122953](https://github.com/NousResearch/hermes-agent/pull/122953) also credits part of the original approach.

## Separate Defensive-Access Approval

On 30 November 2026, I received an email from OpenAI titled **Welcome to OpenAI Daybreak Blue**, dated 03:07:39 UTC. Its approval sentence is:

> We're pleased to let you know you have been approved for OpenAI Daybreak Blue.

The original message is retained in my account. Gmail's recorded authentication results show DKIM, SPF, and DMARC passes. This is a sanitised transcription supplied by me, not a publicly verifiable provider certificate. Recipient details, routing headers, and account-specific links are withheld.

The approval is for Daybreak Blue; it does not include Daybreak Red or establish approval for Anthropic's programme. Anthropic must make its own decision.

## Runner Evidence

* [Existing Windows isolation finding and retained lab evidence](windows-isolation-finding-2026-10-07.md)
* [Original Runner event-authorisation fix and five unchanged regressions](events-revocation-2026-11-08.md)
* [Public CI run: 20 existing tests and the original regression against a reconstructed pre-fix component](https://github.com/furancis/runner-public/actions/runs/46809134348)
* [Exact validation scope and remaining boundaries](defensive-validation-scope.md)
* [7 October refusal](claude-refusal-2026-10-07.md) and [8 October refusal](claude-refusal-2026-10-08.md)
