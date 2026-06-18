export type ProviderName = "local" | "openai" | "anthropic" | "gemini" | "mistral";
export type ScanStrategy = "Fast" | "Balanced" | "Deep" | "Research" | "Recursive";

export interface OpenmythosSettingsShape {
  provider: ProviderName;
  model: string;
  strategy: ScanStrategy;
  maxBranches: number;
  qualityThreshold: number;
  localModelDir: string;
}

export function validateSettingsShape(value: OpenmythosSettingsShape): string[] {
  const errors: string[] = [];
  if (!value.provider) errors.push("provider is required");
  if (!value.model) errors.push("model is required");
  if (value.maxBranches < 1) errors.push("maxBranches must be at least 1");
  if (value.qualityThreshold < 0) errors.push("qualityThreshold must be non-negative");
  return errors;
}
