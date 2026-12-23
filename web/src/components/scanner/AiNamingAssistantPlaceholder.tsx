/**
 * Placeholder for a future AI naming assistant.
 *
 * When a user searches several names in a row that are all taken, this slot
 * will eventually offer tailored naming ideas based on what they tried.
 * Intentionally disabled and kept out of the active user flow for now.
 */
export const ENABLE_AI_NAMING_ASSISTANT = false;
export const AI_ASSISTANT_TAKEN_THRESHOLD = 3;

export interface AiNamingAssistantPlaceholderProps {
  consecutiveTakenCount: number;
  recentTakenQueries: readonly string[];
  onSelectSuggestion?: (name: string) => void;
}

export default function AiNamingAssistantPlaceholder({
  consecutiveTakenCount,
}: AiNamingAssistantPlaceholderProps) {
  if (!ENABLE_AI_NAMING_ASSISTANT || consecutiveTakenCount < AI_ASSISTANT_TAKEN_THRESHOLD) {
    return null;
  }

  return null;
}
