-- Add on-demand SCA + source-map recon tool toggles ported from
-- eBruno-Sec/MISC (apolaki): DependencyIntel, SourceMap.
-- Both default to false (opt-in), so existing projects are unaffected.
ALTER TABLE "projects" ADD COLUMN "dependency_intel_enabled" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "projects" ADD COLUMN "source_map_enabled" BOOLEAN NOT NULL DEFAULT false;
