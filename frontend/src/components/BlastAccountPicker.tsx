import { api } from "../lib/api";
import { shortName, useAsync } from "../lib/hooks";
import { ErrorBox, Field, inputCls } from "./ui";

export function BlastAccountPicker({ value = "", onChange }: { value?: string; onChange: (id: string) => void }) {
  const { data: accounts, error } = useAsync(api.accounts, []);
  if (error) return <ErrorBox msg={error} />;
  return (
    <Field label="Blast radius by account">
      <select className={inputCls} value={accounts?.includes(value) ? value : ""} disabled={!accounts?.length}
        onChange={(event) => onChange(event.target.value)}>
        <option disabled value="">{!accounts ? "Loading accounts…" : accounts.length ? "Choose an account" : "No accounts in this dataset"}</option>
        {accounts?.map((id) => <option key={id} value={id}>{shortName(id)}</option>)}
      </select>
    </Field>
  );
}
