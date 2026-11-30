// Rebuild policy (EDR-REBUILD-01 D11 item 3, backlog GUI-REBUILD-POLICY-1): every rebuild
// policy in force on one page, and the form of the installation policy. A Product's or a
// Release's own policy is edited on the Estate page, where it is found by name.
import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { PolicyTable, RebuildPolicyEditor, type PolicyRecord } from "@/components/rebuild-policy";
import { ErrorPanel, Loading } from "@/components/states";
import { apiGet } from "@/lib/api";
import { useProducts, useWhoAmI } from "@/lib/queries";
import { asArray } from "@/lib/utils";

export function RebuildPolicies() {
  const who = useWhoAmI();
  const products = useProducts();
  const list = useQuery({ queryKey: ["rebuild-policies"], queryFn: async () => asArray<PolicyRecord>(await apiGet("governance", "/rebuild-policies")) });
  const names: Record<string, string> = {};
  for (const p of products.data ?? []) if (p.id) names[p.id] = p.name ?? "";

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle>Rebuild policies in force</CardTitle>
          <CardDescription>
            The installation policy first, then the products and the releases that store their own. A product or release not listed here takes the
            policy of the level above. To give one its own policy, open <a className="text-accent hover:underline" href="#/estate">Estate</a>, pick the
            product or the release, and use the form there.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {list.isError ? (
            <ErrorPanel error={list.error} />
          ) : list.isPending ? (
            <Loading what="policies" />
          ) : (
            <PolicyTable caption="All levels" rows={list.data} names={names} />
          )}
        </CardContent>
      </Card>
      <RebuildPolicyEditor kind="installation" id="" name="" actor={who.data?.user ?? "operator"} canWrite={who.data?.can_write !== false} />
    </div>
  );
}
