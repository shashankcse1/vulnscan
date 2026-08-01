ALTER TABLE tenants ADD COLUMN IF NOT EXISTS stripe_customer_id VARCHAR(128);
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS stripe_subscription_id VARCHAR(128);
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS billing_status VARCHAR(64) DEFAULT 'free';

CREATE TABLE IF NOT EXISTS invoices (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    amount_cents BIGINT NOT NULL DEFAULT 0,
    currency VARCHAR(16) NOT NULL DEFAULT 'usd',
    status VARCHAR(32) NOT NULL,
    stripe_invoice_id VARCHAR(128),
    hosted_invoice_url VARCHAR(1024),
    created_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX IF NOT EXISTS idx_invoices_tenant ON invoices(tenant_id);
