-- Add on-demand cloud IAM (IaC analysis) toggle ported from eBruno-Sec/MISC
-- (apolaki): CloudIam. Defaults to false (opt-in).
ALTER TABLE "projects" ADD COLUMN "cloud_iam_enabled" BOOLEAN NOT NULL DEFAULT false;
