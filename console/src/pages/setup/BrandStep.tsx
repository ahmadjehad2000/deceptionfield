import type { Org } from "../../api/types";
import { BrandForm } from "../../components/BrandForm";

export function BrandStep({ org, save, onNext, onBack }: { org: Org; save: (patch: Record<string, unknown>) => Promise<string | null>; onNext: () => void; onBack?: () => void }) {
  return <BrandForm org={org} save={save} onSaved={onNext} onBack={onBack} title="Brand it" action="Next" />;
}
