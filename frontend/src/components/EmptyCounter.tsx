interface EmptyCounterProps {
  number: number;
  name: string;
  role: string;
  summary: string;
  commandHint: string;
}

export function EmptyCounter({
  number,
  name,
  role,
  summary,
  commandHint,
}: EmptyCounterProps) {
  return (
    <section aria-label={`Counter ${number}: ${name}`}>
      <div className="station-header">
        <div>
          <p className="station-eyebrow">Counter {number} of 5 — {role}</p>
          <h1 className="station-title">{name}</h1>
        </div>
      </div>

      <div className="empty-counter">
        <span className="empty-counter-tag">Waiting for Prompt B / C</span>
        <h2>Counter {number} is empty in this build</h2>
        <p>{summary}</p>
        <code>{commandHint}</code>
      </div>
    </section>
  );
}
