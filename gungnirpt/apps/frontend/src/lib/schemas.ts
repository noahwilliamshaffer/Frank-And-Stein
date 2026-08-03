/**
 * Zod schemas for form validation. Mirror the API's Pydantic schemas.
 *
 * (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
 */

import { z } from "zod";

export const LoginSchema = z.object({
  email: z.string().email("Enter a valid email address."),
  password: z.string().min(8, "Password must be at least 8 characters."),
});
export type LoginForm = z.infer<typeof LoginSchema>;

export const RegisterSchema = z.object({
  email: z.string().email(),
  password: z
    .string()
    .min(12, "Password must be at least 12 characters.")
    .max(72, "Password cannot exceed 72 characters (bcrypt limit)."),
  role: z.enum(["admin", "team_lead", "pentester", "viewer"]),
});
export type RegisterForm = z.infer<typeof RegisterSchema>;

export const EngagementCreateSchema = z.object({
  name: z.string().min(1).max(200),
  client_name: z.string().max(200).optional().or(z.literal("")),
  description: z.string().max(4000).optional().or(z.literal("")),
});
export type EngagementCreateForm = z.infer<typeof EngagementCreateSchema>;

export const ScopeCreateSchema = z.object({
  type: z.enum(["domain", "ip", "cidr", "url", "asn"]),
  value: z.string().min(1).max(2000),
  notes: z.string().max(4000).optional().or(z.literal("")),
});
export type ScopeCreateForm = z.infer<typeof ScopeCreateSchema>;

export const ApprovalRequestSchema = z.object({
  engagement_id: z.string().uuid(),
  risk_level: z.enum(["R4", "R5"]),
  action_type: z.string().min(1).max(100),
  target: z.string().min(1).max(2000),
  justification: z
    .string()
    .min(10, "Reviewers need real context — at least 10 characters.")
    .max(4000),
  expected_impact: z.string().max(4000).optional().or(z.literal("")),
  rollback_condition: z.string().max(4000).optional().or(z.literal("")),
});
export type ApprovalRequestForm = z.infer<typeof ApprovalRequestSchema>;
