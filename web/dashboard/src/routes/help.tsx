// Help (GUI clean-up 2026-12-08): the User guide and the FAQ, linked from the top right of every
// page. The guide is one static page built from docs/USER-GUIDE.md (GUI-USER-GUIDE-1); the top
// bar opens it in a new tab, and this card serves anyone who still has the old #/guide link.
import { GUIDE_URL } from "@/app/topbar";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export function Guide() {
  return (
    <Card className="max-w-2xl">
      <CardHeader>
        <CardTitle>User guide</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-2 pb-4 text-ink-2">
        <p>
          <a href={GUIDE_URL} target="_blank" rel="noopener noreferrer" className="text-accent hover:underline">
            Open the user guide
          </a>{" "}
          in a new tab. It is the guide of the version that is running.
        </p>
        <p>
          The <a href="#/faq" className="text-accent hover:underline">FAQ</a> answers the most common questions.
        </p>
      </CardContent>
    </Card>
  );
}

// Plain answers to what people ask most. Each answer only describes what the screens do; it
// never names a product, project or customer.
export const FAQ: { q: string; a: string }[] = [
  {
    q: "How do I add a release?",
    a: "Open SBOM manager, pick or create the product, project and release, and upload its SBOM (CycloneDX or SPDX). Themis reads the components and matches them against the CVE feeds by itself.",
  },
  {
    q: "Where do I see what is open for one release?",
    a: "Open Estate, pick the project, and click the release. The Vulnerabilities list shows one row per CVE, most urgent first. Click a row for the details.",
  },
  {
    q: "How do I decide a vulnerability?",
    a: "Open the row, then Decide. Pick a Position (for example affected or not affected), write why, and record it. A decision is always made by a person or a policy, never by the AI alone.",
  },
  {
    q: "What does the AI do?",
    a: "It only suggests. It can recommend a Position, explain a CVE, or plan the upgrades. Nothing it says becomes a decision until a person accepts it.",
  },
  {
    q: "What is the PSIRT early alert on the Overview?",
    a: "New CVEs from the world that may hit our components, before Themis has judged them. It opens on Critical CVEs of the last 30 days. Use the drop-downs to change the severity, the time window or what is shown.",
  },
  {
    q: "Why does the same CVE show on many releases?",
    a: "Each release carries its own copy of the component. A decision can be copied to other releases of the same product from the Decide page.",
  },
  {
    q: "Why are some numbers missing or marked stale?",
    a: "A feed may be behind or failing. Settings, then Feeds, shows each feed and when it last reported.",
  },
  {
    q: "Where are the settings?",
    a: "The gear at the bottom of the left menu. It shows the running version, the feeds, how the AI is doing, the rebuild policy, and (for an admin) the Admin page.",
  },
];

export function Faq() {
  return (
    <Card className="max-w-3xl">
      <CardHeader>
        <CardTitle>Frequently asked questions</CardTitle>
      </CardHeader>
      <CardContent className="pb-4">
        <dl className="flex flex-col gap-4">
          {FAQ.map((f) => (
            <div key={f.q}>
              <dt className="font-semibold">{f.q}</dt>
              <dd className="mt-1 text-ink-2">{f.a}</dd>
            </div>
          ))}
        </dl>
      </CardContent>
    </Card>
  );
}
