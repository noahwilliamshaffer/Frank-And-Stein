-- Add on-demand exposed-file / info-disclosure scan toggle ported from
-- eBruno-Sec/MISC (apolaki): Exposure. Defaults to false (opt-in).
ALTER TABLE "projects" ADD COLUMN "exposure_enabled" BOOLEAN NOT NULL DEFAULT false;
