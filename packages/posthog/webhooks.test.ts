import * as crypto from 'node:crypto';

import type { WebhookRequest } from 'corsair/core';

import { verifyPostHogWebhookSignature } from './webhooks/types';

describe('verifyPostHogWebhookSignature', () => {
	const secret = 'test-posthog-webhook-secret';
	const rawBody = '{"event":"$pageview","distinct_id":"123"}';
	const validSig = crypto
		.createHmac('sha256', secret)
		.update(rawBody)
		.digest('hex');

	const baseRequest = (): WebhookRequest<unknown> => ({
		rawBody,
		headers: { 'x-posthog-signature': validSig },
		payload: {},
	});

	it('returns valid when HMAC matches', () => {
		const r = verifyPostHogWebhookSignature(baseRequest(), secret);
		expect(r.valid).toBe(true);
		expect(r.error).toBeUndefined();
	});

	it('returns invalid when signature does not match', () => {
		const req: WebhookRequest<unknown> = {
			...baseRequest(),
			headers: { 'x-posthog-signature': 'deadbeef' },
		};
		const r = verifyPostHogWebhookSignature(req, secret);
		expect(r.valid).toBe(false);
		expect(r.error).toMatch(/Invalid signature/);
	});

	it('returns invalid when secret is missing', () => {
		const r = verifyPostHogWebhookSignature(baseRequest(), undefined);
		expect(r.valid).toBe(false);
		expect(r.error).toMatch(/Missing webhook secret/);
	});

	it('returns invalid when rawBody is missing', () => {
		const req = { ...baseRequest(), rawBody: undefined };
		const r = verifyPostHogWebhookSignature(req, secret);
		expect(r.valid).toBe(false);
		expect(r.error).toMatch(/raw body/);
	});

	it('returns invalid when signature header is missing', () => {
		const req = { ...baseRequest(), headers: {} };
		const r = verifyPostHogWebhookSignature(req, secret);
		expect(r.valid).toBe(false);
		expect(r.error).toMatch(/x-posthog-signature/);
	});
});
