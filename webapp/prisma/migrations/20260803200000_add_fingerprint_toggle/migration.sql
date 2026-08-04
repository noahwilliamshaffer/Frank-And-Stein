-- Add on-demand binary-free tech-fingerprint toggle ported from eBruno-Sec/MISC
-- (apolaki): Fingerprint. Defaults to false (opt-in).
ALTER TABLE "projects" ADD COLUMN "fingerprint_enabled" BOOLEAN NOT NULL DEFAULT false;
