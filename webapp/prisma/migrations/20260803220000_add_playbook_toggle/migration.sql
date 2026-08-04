-- Add on-demand advisory test-playbook (Round Table) toggle ported from
-- eBruno-Sec/MISC (apolaki): Playbook. Defaults to false (opt-in).
ALTER TABLE "projects" ADD COLUMN "playbook_enabled" BOOLEAN NOT NULL DEFAULT false;
