/**
 * Curated corpus of benign texts that must pass all guardkit guards
 * without false positives. Keeping this corpus explicit makes any
 * regression in precision immediately visible.
 */
export const CLEAN_CORPUS: readonly string[] = [
  // Everyday SaaS & customer support prose
  'Hi, can you help me reconcile invoice INV-2026-0042 for order #1234567890?',
  'Our annual subscription renewed on 2026-12-09 at 09:17:17 UTC.',
  'Please check shipment tracking 9400111899223344556677 and ticket #482910.',
  'The total charge was $1,234,567.89 across 1200 seats.',
  'You can ship to Beverly Hills, CA 90210-1234 before 12/09/2026.',

  // Networking, versions, hashes, UUIDs, paths
  'Server 192.168.1.100 listens on port 8080; fallback is 10.0.0.1:5432.',
  'Upgraded openloops from v0.26.0 to v0.27.0 (release 2.14.100.3).',
  'Correlation UUID: 550e8400-e29b-41d4-a716-446655440000.',
  'Git commit a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2 passed CI.',
  'SHA-256 digest: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  'Read /Volumes/Bolt-SD/Projects/Labs/openloops-guardkit/src/index.ts for details.',
  'See https://docs.openloopsai.co/guardrails?section=input-guards for usage.',

  // Long identifiers & prose that look superficially complex
  'The getCustomerBillingAccountDetails handler uses internationalization-configuration-manager.',
  'Module application_configuration_repository initializes v2-service-account-manager-prod.',
  'We use a disk-based storage engine, not an in-memory cache.',
  'Nobody wants to be the bearer of bad news during a release freeze.',
  'Please look at 12 34 56 in the audit table and 100 200 300 in the chart.',
  'The fixture checksum is Q7m!vR2#kP9@xL4$wT8&nC6.',

  // Documentation placeholders (should not block docs/examples)
  'Set Authorization: Bearer <your-token> and OPENAI_API_KEY=YOUR_API_KEY in .env.',
  'Example config: api_key=example_placeholder_value and postgres://user:password@localhost:5432/dev.',
  'Use sk-example-placeholder-value or xxxxxxxxxxxxxxxxxxxxxxxx for local tests.',

  // Benign Base64 (plain text & non-secret JSON)
  'Encoded greeting: SGVsbG8gd29ybGQhIFRoaXMgaXMgYSB0ZXN0Lg==',
  'User claim payload: eyJ1c2VySWQiOiIxMjM0NSIsInJvbGUiOiJ1c2VyIn0=',

  // Invalid IBAN lookalikes (bad mod-97, wrong length, unsupported country, bad check digits)
  'Invalid DE checksum: DE89370400440532013001',
  'Too short for DE: DE893704004405320130',
  'Unsupported country US: US89370400440532013000',
  'Zero check digits: DE00370400440532013000',
  'Reference ID GB12ABCD1234567890',

  // Non-phone hyphenated numbers & SSN-like 3-2-4
  'Pattern 123-45-6789 and issue 2026-1209 are internal reference codes.',
  'Date range 09-12-2026 to 12.09.2026 is closed.',
];
