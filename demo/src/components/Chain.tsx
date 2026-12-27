import classes from "./Chain.module.css";

const LINKS = [
  { name: "GLEIF Root", description: "Approves GLEIF External" },
  { name: "GLEIF External", description: "Qualifies the issuers" },
  { name: "Qualified issuer", description: "Issues to organizations" },
  { name: "Legal entity", description: "Holds a vLEI" },
  { name: "Role", description: "Someone who acts for it" },
];

/** Each one gets its trust from the one before it */
export function Chain() {
  return (
    <ol className={classes.chain} aria-label="The chain of trust of the vLEI">
      {LINKS.map(({ name, description }) => (
        <li key={name} className={classes.link}>
          <strong>{name}</strong>
          <span>{description}</span>
        </li>
      ))}
    </ol>
  );
}
