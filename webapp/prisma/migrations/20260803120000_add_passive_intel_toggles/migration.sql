-- Add on-demand passive-intelligence recon tool toggles ported from
-- eBruno-Sec/MISC (apolaki): Dorks, CloudIntel, DnsIntel, GithubRecon.
-- All default to false (opt-in), so existing projects are unaffected.
ALTER TABLE "projects" ADD COLUMN "dorks_enabled" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "projects" ADD COLUMN "cloud_intel_enabled" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "projects" ADD COLUMN "dns_intel_enabled" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "projects" ADD COLUMN "github_recon_enabled" BOOLEAN NOT NULL DEFAULT false;
