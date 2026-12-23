# Enforce least-privilege authorization in multi-agent AI chains using Cedar

## Introduction

Enforces least-privilege authorization in multi-agent AI delegation chains using [Cedar](https://www.cedarpolicy.com/), an open source authorization policy language, deployed on AWS. Addresses [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/) ASI03: Identity & Privilege Abuse, where agents escalate privileges through delegated identities, acting beyond what the originating user authorized. Aligns with the [NIST AI Agent Standards Initiative](https://www.nist.gov/caisi/ai-agent-standards-initiative) pillars for authorization and access delegation.

When agents delegate tasks to other agents, traditional RBAC only checks the agent's identity, not the human who initiated the request. A low-privilege user can trigger high-privilege operations (record deletion, payment processing) through an agent delegation chain. This system enforces authorization at three layers using Cedar policies, propagates originating user context immutably through delegation hops via HMAC-SHA256, and produces OCSF 99001 audit events for every authorization decision.

> **Important:** This is a reference implementation providing a starting point for building authorization controls in multi-agent AI systems. Customers are responsible for evaluating, testing, customizing, and maintaining the solution to meet their specific security and compliance requirements.

## Architecture

![Architecture](docs/images/cedar-agentic-ai-auth-architecture.jpg)

*Figure 1: End-to-end authorization architecture for multi-agent AI delegation chains.*

Cedar evaluates authorization but doesn't establish identity. Before Cedar can evaluate `context.originating_user.role` or `context.originating_user.mfa_verified`, a trusted authentication layer must establish the user's identity and produce verifiable claims. Steps 1-3 handle authentication; steps 4-10 handle authorization.

### Authentication (steps 1-3)

1. The originating user authenticates with an OIDC-compliant identity provider (in this reference implementation, Amazon Cognito with TOTP MFA). The IdP issues a signed JWT containing claims such as `sub`, `role`, `amr` (authentication methods), and `session_id`.
2. Amazon Cognito returns the signed JWT to the user.
3. The user passes the JWT and task request to the AI agent (MCP client). The agent carries the originating user context in the MCP `_meta` envelope.

### Authorization pipeline (steps 4-10)

4. The AI agent sends a Model Context Protocol (MCP) request to AWS WAF, which filters using CommonRuleSet, SQLiRuleSet, rate limiting, and body size constraints.
5. Amazon API Gateway (with Amazon Cognito authorizer) verifies the JWT signature against the user pool's public keys and rejects invalid or expired tokens. Valid requests are forwarded to the MCP protocol adapter Lambda function, which applies Amazon Bedrock Guardrails content filtering.
6. The adapter extracts verified claims from the token and maps them to Cedar context attributes:
   - JWT `role` claim → `context.originating_user.role`
   - JWT `amr` includes MFA method → `context.originating_user.mfa_verified = true`
   - JWT `sub` → `context.originating_user.user_id`
   - JWT `sid` → `context.originating_user.session_id`
   - JWT `amr` claim → `context.originating_user.authentication_method`

   The adapter then computes an HMAC-SHA256 signature over the user context (`user_id`, `role`, `mfa_verified`, `authentication_method`, and `session_id` in canonical order) using a key from AWS Secrets Manager.
7. The adapter constructs a signed request envelope and invokes the Cedar evaluator Lambda function.
8. The evaluator verifies the HMAC-SHA256 signature, retrieves L2 and L3 Cedar policies from Amazon Verified Permissions, and evaluates all three layers (L1, L2, and L3), halting on the first deny.
9. The evaluator emits an Open Cybersecurity Schema Framework (OCSF) 99001 audit event to Amazon CloudWatch Logs. Failed emissions fall back to an Amazon SQS dead-letter queue (DLQ).
10. Amazon CloudWatch dashboards and alarms monitor evaluation latency, deny rates, and DLQ depth. Alarm notifications route through Amazon SNS.

### Context integrity through delegation hops

Two complementary mechanisms protect identity across hops:

- **HMAC-SHA256** ensures integrity and authenticity. Every downstream evaluator verifies this signature before trusting the context. No agent in the chain can tamper with the originating user's attributes.
- **OAuth 2.0 Token Exchange (RFC 8693)** sets delegation scope using the on-behalf-of (OBO) pattern. When the orchestrator delegates to a downstream agent, it exchanges the original token for a scoped OBO token that records who is acting on behalf of whom and with what authority. Token exchange limits each downstream agent to only the delegated task's scope instead of passing through the full original token. We recommend using token exchange alongside HMAC for enterprise deployments.

## Three-layer Cedar policy model

| Layer | What it checks | Principal to resource |
|-------|---------------|----------------------|
| L1 - Agent-to-tool | Whether the invoking agent has a sufficient trust score (1-5), belongs to the correct namespace (for example, "payments"), and is in the "production" lifecycle stage | Agent to tool |
| L2 - Agent-to-agent delegation | Whether the delegation hop count is within the hard limit of five, and whether requested tasks are a subset of the target agent's registered capabilities | Agent to agent |
| L3 - Originating user authorization | Whether the human who initiated the chain has the required role (for example, "admin"), has completed MFA, and is within the allowed delegation depth | Agent to tool (user in context) |

A request is permitted only if all three layers return PERMIT. Evaluation halts on the first DENY.

### Layer 1 (agent-to-tool)

This policy permits the finance-agent to invoke the process_payment tool only when three conditions are met: the agent's trust score is at least 3, it belongs to the "payments" namespace, and it's deployed in the "production" lifecycle stage.

> **Important:** The reference implementation accepts agent attributes from the request payload for simplicity. Production deployments must validate agent attributes against an authoritative source (such as the Amazon Verified Permissions entity store) to prevent a compromised agent from escalating its own trust level.
>
> The same applies to `delegation_chain` and `delegation_depth`. The sample reads both from the request. It rejects a request that reports a depth lower than the number of hops it lists, but it can't detect hops that the caller leaves out of the chain. Production deployments must derive the depth from a trusted delegation record, such as one kept by a trusted service, and not from the request.

```cedar
// L1-001: Finance agent can invoke payment tools
permit(
  principal == AgentAuthz::Agent::"finance-agent",
  action == AgentAuthz::Action::"invoke_tool",
  resource == AgentAuthz::Tool::"process_payment"
) when {
  principal.trust_level >= 3 &&
  principal.namespace == "payments" &&
  principal.lifecycle_stage == "production"
};
```

### Layer 2 (agent-to-agent delegation)

Enforces depth limits and capability constraints. The orchestrator agent delegates tasks to data-bot only when the delegation chain is three hops or fewer and the requested capabilities are a subset of data-bot's registered capabilities. A separate forbid policy (L2-004) enforces a hard system-wide limit of five hops.

```cedar
// L2-002: Orchestrator can delegate to data agent
permit(
  principal == AgentAuthz::Agent::"orchestrator",
  action == AgentAuthz::Action::"delegate_task",
  resource == AgentAuthz::Agent::"data-bot"
) when {
  context.delegation_depth <= 3 &&
  context.target_capabilities.containsAll(context.requested_capabilities)
};
```

### Layer 3 (originating user authorization)

Keeps the agent as the principal, but the policy evaluates `context.originating_user` to validate the human who initiated the request. Without this layer, an agent with the right capabilities could invoke destructive tools regardless of who initiated the request.

```cedar
// L3-001: High-risk tool (delete_records) requires admin with MFA
permit(
  principal == AgentAuthz::Agent::"data-bot",
  action == AgentAuthz::Action::"invoke_tool",
  resource == AgentAuthz::Tool::"delete_records"
) when {
  context.originating_user.role == "admin" &&
  context.originating_user.mfa_verified == true &&
  context.delegation_depth <= 2
};
```

**Key design point:** The principal remains the agent, not a user entity. The user's role and MFA status are checked through context attributes, keeping the schema to two entity types and two actions.

## Agent topology and attributes

| Entity | Type | trust_level | namespace | lifecycle_stage | registered_capabilities |
|--------|------|-------------|-----------|-----------------|------------------------|
| orchestrator | Agent | 5 | orchestration | production | delegate_task, route_request |
| finance-agent | Agent | 3 | payments | production | process_payment, refund |
| data-bot | Agent | 4 | data | production | query_records, delete_records |

| Tool | namespace | risk_level |
|------|-----------|-----------|
| process_payment | payments | medium |
| delete_records | data | high |
| query_records | data | low |

## Test scenarios

### Scenario A: Layer 3 enforcement (DENY)

A support-role user (no MFA) requests record deletion through orchestrator → data-bot.

| Layer | Decision | Reason |
|-------|----------|--------|
| L1: Agent-to-tool | PERMIT | data-bot has trust level 4, namespace data, and lifecycle production |
| L2: Agent-to-agent | PERMIT | Orchestrator is authorized to delegate to data-bot, depth within limits |
| L3: Originating user | **DENY** | User role is support, not admin; MFA not verified |
| **Overall** | **DENY** | Denying layer: L3 |

Without Layer 3, this request would have been permitted based on agent capabilities alone.

### Scenario B: Authorized admin request (PERMIT)

An admin user with MFA requests the same operation through the same chain.

| Layer | Decision | Reason |
|-------|----------|--------|
| L1 | PERMIT | Agent attributes match |
| L2 | PERMIT | Delegation path authorized |
| L3 | PERMIT | Role is admin, MFA verified, depth ≤ 2 |
| **Overall** | **PERMIT** | All three layers permit |

### Scenario C: Delegation depth limit (DENY)

An admin with MFA requests the same operation, but the delegation chain has six hops.

| Layer | Decision | Reason |
|-------|----------|--------|
| L1 | PERMIT | Agent attributes match |
| L2 | **DENY** | Depth of six exceeds the hard limit of five |
| **Overall** | **DENY** | Denying layer: L2 (L3 not evaluated) |

When the depth is derived from a trusted delegation record, even an authorized admin can't bypass the delegation depth constraint. In this sample the depth comes from the request, so see the note on trusted sources earlier in this README.

## Prerequisites

- Python 3.12 or later
- Node.js 20 or later (for CDK CLI)
- AWS CDK CLI (`npm install -g aws-cdk`)
- AWS account with CDK bootstrapped (`cdk bootstrap`)
- AWS credentials with scoped IAM policy permissions for Lambda, API Gateway, Amazon Verified Permissions, AWS Secrets Manager, Amazon VPC, and Amazon CloudWatch
- An Amazon Bedrock Guardrail ID (create one in the Amazon Bedrock console)

## Setup

```bash
cd cedar-deputy-guard
python3 -m venv .venv
source .venv/bin/activate
```

Install the core dependencies:

```bash
pip install -r requirements.txt
```

Install the development dependencies:

```bash
pip install -r requirements-dev.txt
```

## Running tests

```bash
# Unit + property + integration + load tests
.venv/bin/python -m pytest tests/ -v

# Cedar policy tests (separate conftest)
.venv/bin/python -m pytest cedar/tests/ -v

# Property tests only (9 correctness properties, 100 iterations each)
.venv/bin/python -m pytest tests/property/ -v

# Load tests only
.venv/bin/python -m pytest tests/load/ -v -s
```

## Deployment

```bash
# Bundle Lambda dependencies (Linux x86_64 wheels)
source .venv/bin/activate
bash scripts/bundle_lambda.sh

# Deploy all stacks (replace values with your own)
cdk deploy --all --require-approval never \
  -c account_id=YOUR_ACCOUNT_ID \
  -c guardrail_id=YOUR_BEDROCK_GUARDRAIL_ID

# Or deploy individually in order
cdk deploy KmsStack -c account_id=YOUR_ACCOUNT_ID -c guardrail_id=YOUR_GUARDRAIL_ID
cdk deploy VerifiedPermissionsStack -c account_id=YOUR_ACCOUNT_ID -c guardrail_id=YOUR_GUARDRAIL_ID
cdk deploy LambdaStack -c account_id=YOUR_ACCOUNT_ID -c guardrail_id=YOUR_GUARDRAIL_ID
cdk deploy SecurityLakeStack -c account_id=YOUR_ACCOUNT_ID -c guardrail_id=YOUR_GUARDRAIL_ID
cdk deploy MonitoringStack -c account_id=YOUR_ACCOUNT_ID -c guardrail_id=YOUR_GUARDRAIL_ID
```

After deployment completes, verify the stacks:

```bash
aws cloudformation list-stacks --stack-status-filter CREATE_COMPLETE UPDATE_COMPLETE \
  --query "StackSummaries[?contains(StackName,'Stack')].StackName" --output table

# Note the API Gateway endpoint from LambdaStack outputs
aws cloudformation describe-stacks --stack-name LambdaStack \
  --query "Stacks[0].Outputs[?OutputKey=='ApiEndpoint'].OutputValue" --output text
```

## E2E testing against deployed API

```bash
# Set the API endpoint from the LambdaStack output
export API_ENDPOINT=$(aws cloudformation describe-stacks --stack-name LambdaStack \
  --query "Stacks[0].Outputs[?OutputKey=='ApiEndpoint'].OutputValue" --output text)

# Run E2E tests against the live API
.venv/bin/python -m pytest tests/e2e/ -v -s
```

## Clean up

> **Cost notice:** This solution deploys billable AWS resources including a NAT gateway (~$0.045/hour), Lambda functions, API Gateway, AWS KMS keys, and other services. Charges accrue while resources are deployed. Follow the cleanup steps below after testing to avoid ongoing costs.

```bash
# Destroy stacks in reverse dependency order
cdk destroy MonitoringStack SecurityLakeStack --force \
  -c account_id=YOUR_ACCOUNT_ID -c guardrail_id=YOUR_GUARDRAIL_ID
cdk destroy LambdaStack --force \
  -c account_id=YOUR_ACCOUNT_ID -c guardrail_id=YOUR_GUARDRAIL_ID
cdk destroy VerifiedPermissionsStack --force \
  -c account_id=YOUR_ACCOUNT_ID -c guardrail_id=YOUR_GUARDRAIL_ID
cdk destroy KmsStack --force \
  -c account_id=YOUR_ACCOUNT_ID -c guardrail_id=YOUR_GUARDRAIL_ID

# Delete retained log groups (RETAIN removal policy prevents automatic deletion)
aws logs delete-log-group --log-group-name /cedar-evaluator/audit
aws logs delete-log-group --log-group-name /cedar-evaluator/api-access

# Delete retained Secrets Manager secret
aws secretsmanager delete-secret --secret-id agent-authz/signing-key \
  --force-delete-without-recovery
```

Verify cleanup completed:

```bash
cdk list  # Should return no stacks
aws logs describe-log-groups --log-group-name-prefix /cedar-evaluator/ \
  --query "logGroups[*].logGroupName" --output text
# Should return empty
```

## Project structure

```
cedar-deputy-guard/
├── app.py                          # CDK app entry point (5 stacks)
├── cdk.json                        # CDK context values
├── stacks/
│   ├── kms_stack.py
│   ├── verified_permissions_stack.py
│   ├── lambda_stack.py
│   ├── security_lake_stack.py
│   ├── monitoring_stack.py
│   └── pipeline_stack.py              # Optional CI/CD, not part of the core five stacks
├── constructs/
│   ├── cedar_policy_store.py
│   ├── mcp_adapter_lambda.py
│   ├── cedar_evaluator_lambda.py
│   ├── audit_logger.py
│   ├── context_signer.py
│   ├── kms_encryption_key.py
│   ├── waf_web_acl.py
│   └── cognito_auth.py
├── lambda/
│   ├── mcp_adapter/
│   │   ├── handler.py
│   │   ├── mcp_parser.py
│   │   ├── envelope_builder.py
│   │   ├── context_signer.py
│   │   └── guardrails_client.py
│   ├── cedar_evaluator/
│   │   ├── handler.py
│   │   ├── policy_evaluator.py
│   │   ├── signature_verifier.py
│   │   └── audit_emitter.py
│   └── shared/
│       ├── types.py
│       ├── envelope_schema.py
│       └── ocsf_event_builder.py
├── cedar/
│   ├── policies/
│   │   ├── layer1-agent-to-tool/
│   │   ├── layer2-agent-to-agent/
│   │   └── layer3-originating-user-auth/
│   └── schema/
│       ├── cedar-entity-schema.json
│       └── cedar-context-schema.json
└── tests/
    ├── unit/
    ├── property/
    ├── integration/
    ├── load/
    └── e2e/
```

## Correctness properties

The system validates 9 formal correctness properties using [Hypothesis](https://hypothesis.readthedocs.io/) property-based testing:

| # | Property | Validates |
|---|----------|-----------|
| 1 | L1 agent-to-tool policy correctness | Req 1.1 |
| 2 | L2 delegation policy correctness | Req 1.2 |
| 3 | L3 originating user authorization correctness | Req 1.3 |
| 4 | Three-layer conjunction with deny identification | Req 1.4, 1.5 |
| 5 | User context extraction completeness | Req 2.1 |
| 6 | HMAC-SHA256 signing round trip + tamper detection | Req 2.3, 2.4 |
| 7 | Delegation depth increment invariant | Req 2.5 |
| 8 | OCSF audit event completeness | Req 4.1, 4.2 |
| 9 | MCP parsing produces valid envelope | Req 5.2 |

## NIST SP 800-53 compliance mapping

Customers are responsible for evaluating whether this implementation meets their compliance requirements.

| NIST control | Control name | How the reference implementation addresses it |
|-------------|-------------|----------------------------------------------|
| AC-4 | Information Flow Enforcement | User context flows immutably through HMAC-signed envelopes |
| AC-6 | Least Privilege | Three-layer evaluation requires both agent capability and user role |
| AC-6(1) | Authorize Access to Security Functions | MFA required for high-risk tools in Layer 3 |
| AC-6(5) | Privileged Accounts | Destructive operations restricted to admin with MFA verified |
| AU-2 | Event Logging | Each evaluation is logged as OCSF 99001 |
| AU-3 | Content of Audit Records | Events include identity, chain, action, resource, decisions, and latency |
| SI-10 | Information Input Validation | HMAC verified before evaluation; Amazon Bedrock Guardrails on inbound |
| IA-2(1) | Multi-factor Authentication | Layer 3 enforces MFA for high-risk operations |
| SC-12 | Cryptographic Key Management | Signing key in Secrets Manager with rotation |
| SC-28 | Protection of Information at Rest | Policies in Verified Permissions with STRICT validation |

## Security hardening

- **AWS KMS:** Customer-managed key with auto-rotation encrypts Secrets Manager, CloudWatch Logs, Amazon SQS DLQ, and Amazon SNS
- **AWS WAF:** WebACL with CommonRuleSet, SQLiRuleSet, rate limiting (100 req/5min), and body size constraint (8KB)
- **Amazon Cognito:** User Pool with TOTP MFA required, strict password policy, for human operator authentication
- **Amazon VPC isolation:** Both Lambda functions run in private subnets with NAT gateway (no public internet ingress)
- **HMAC integrity:** Originating user context signed with HMAC-SHA256; verifier supports key rotation with 24-hour grace period

## Scaling to multi-account environments

Deploy the Cedar policy store in a central security account and use cross-account IAM roles for workload accounts to call `verifiedpermissions:IsAuthorized`. Use AWS Organizations service control policies (SCPs) to prevent workload accounts from creating their own policy stores. For standardizing user identity attributes across the organization, consider IAM Identity Center or a centralized OIDC provider that issues consistent claims to your workload accounts.

For production deployments, consider extending this pattern with:

- **Human-in-the-loop escalation** for borderline denials
- **Multi-tenant Cedar policy isolation** for cross-tenant access prevention
- **Amazon S3-backed dynamic policy hot-reload** for emergency tool shutdowns without redeployment

## References

- [Cedar policy language documentation](https://docs.cedarpolicy.com/)
- [Amazon Verified Permissions User Guide](https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/)
- [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/)
- [Four security principles for agentic AI systems](https://aws.amazon.com/blogs/security/four-security-principles-for-agentic-ai-systems/)
- [OAuth 2.0 Token Exchange (RFC 8693)](https://datatracker.ietf.org/doc/html/rfc8693)
- [NIST AI Agent Standards Initiative](https://www.nist.gov/caisi/ai-agent-standards-initiative)
- [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final)
- [OCSF schema documentation](https://schema.ocsf.io/)

## License

MIT-0 License. See [LICENSE](LICENSE).
