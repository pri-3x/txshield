import type { Confidence, RiskCategory, Severity } from "@txshield/sdk";

/** Risk bands. Yellow to red is used for these and nothing else. */
export type Tone = RiskCategory;

export const CATEGORY: Record<RiskCategory, { label: string; range: string; min: number }> = {
  low: { label: "Low", range: "0–19", min: 0 },
  moderate: { label: "Moderate", range: "20–39", min: 20 },
  elevated: { label: "Elevated", range: "40–59", min: 40 },
  high: { label: "High", range: "60–79", min: 60 },
  critical: { label: "Critical", range: "80–100", min: 80 },
};

export const CATEGORY_ORDER: RiskCategory[] = ["low", "moderate", "elevated", "high", "critical"];

export const SEVERITY: Record<Severity, { label: string; tone: Tone; rank: number }> = {
  info: { label: "Info", tone: "low", rank: 0 },
  low: { label: "Low", tone: "low", rank: 1 },
  medium: { label: "Medium", tone: "moderate", rank: 2 },
  high: { label: "High", tone: "high", rank: 3 },
  critical: { label: "Critical", tone: "critical", rank: 4 },
};

export const CONFIDENCE_LABEL: Record<Confidence, string> = { low: "Low confidence", medium: "Medium confidence", high: "High confidence" };

/**
 * Classes per tone (complete literals, so the compiler sees them). `scope`
 * sets the tone for the tinted parts in globals.css: verdict, disc, tags.
 */
export const TONE: Record<Tone, { scope: string; tag: string; fill: string; stroke: string; ink: string; mark: string }> = {
  low: { scope: "tone-low", tag: "tone-low tag-tone", fill: "fill-low-mark", stroke: "stroke-low-mark", ink: "text-low-ink", mark: "bg-low-mark" },
  moderate: { scope: "tone-moderate", tag: "tone-moderate tag-tone", fill: "fill-moderate-mark", stroke: "stroke-moderate-mark", ink: "text-moderate-ink", mark: "bg-moderate-mark" },
  elevated: { scope: "tone-elevated", tag: "tone-elevated tag-tone", fill: "fill-elevated-mark", stroke: "stroke-elevated-mark", ink: "text-elevated-ink", mark: "bg-elevated-mark" },
  high: { scope: "tone-high", tag: "tone-high tag-tone", fill: "fill-high-mark", stroke: "stroke-high-mark", ink: "text-high-ink", mark: "bg-high-mark" },
  critical: { scope: "tone-critical", tag: "tone-critical tag-tone", fill: "fill-critical-mark", stroke: "stroke-critical-mark", ink: "text-critical-ink", mark: "bg-critical-mark" },
};
