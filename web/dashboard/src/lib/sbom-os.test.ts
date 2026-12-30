import { describe, expect, it } from "vitest";
import { sbomOs, sbomOsLabel } from "./sbom-os";

const os = (d: unknown) => sbomOs(JSON.stringify(d));
const entry = (name: string, version: string) => ({ type: "operating-system", name, version });

describe("sbomOs", () => {
  it.each([
    ["redhat", "8.10", "Red Hat Enterprise Linux"],
    ["rhel", "9.0", "Red Hat Enterprise Linux"],
    ["rocky", "9.5", "Rocky Linux"],
    ["alpine", "3.21.2", "Alpine Linux"],
    ["someos", "1", "someos"],
  ])("reads the CycloneDX operating-system entry: %s %s", (name, version, want) => {
    expect(os({ components: [{ type: "library", name: "a" }, entry(name, version)] })).toEqual({ name: want, version });
  });

  it("reads the SPDX operating-system package", () => {
    expect(os({ packages: [{ name: "alpine", versionInfo: "3.20.3", primaryPackagePurpose: "OPERATING-SYSTEM" }] })).toEqual({ name: "Alpine Linux", version: "3.20.3" });
  });

  it("falls back to the distro most packages carry, in both spellings and in SPDX", () => {
    const rpm = (n: string, d: string) => ({ purl: `pkg:rpm/x/${n}@1?arch=x86_64&distro=${d}` });
    expect(os({ components: [rpm("a", "rhel-8.8"), rpm("b", "rhel-8.10"), rpm("c", "rhel-8.10"), { purl: "pkg:gem/rack@2" }] })).toEqual({ name: "Red Hat Enterprise Linux", version: "8.10" });
    expect(os({ components: [{ purl: "pkg:apk/alpine/musl@1.2?distro=3.20.2" }] })).toEqual({ name: "Alpine Linux", version: "3.20.2" });
    expect(os({ components: [{ purl: "pkg:apk/wolfi/x@1?distro=wolfi" }] })).toEqual({ name: "Wolfi", version: "" });
    expect(os({ packages: [{ externalRefs: [{ referenceLocator: "pkg:rpm/rocky/a@1?distro=rocky-9.5" }] }] })).toEqual({ name: "Rocky Linux", version: "9.5" });
  });

  it("says UBI only when the document says so", () => {
    const rh = entry("redhat", "9.4");
    const ubi = { name: "Red Hat UBI", version: "9.4" };
    expect(os({ metadata: { component: { name: "registry.example.com/ubi9/ubi-minimal:9.4" } }, components: [rh] })).toEqual(ubi);
    expect(os({ metadata: { component: { name: "example/app:1", properties: [{ name: "aquasecurity:trivy:Labels:com.redhat.component", value: "ubi9-container" }] } }, components: [rh] })).toEqual(ubi);
    expect(os({ metadata: { component: { name: "example/app:1" } }, components: [rh] })?.name).toBe("Red Hat Enterprise Linux");
    expect(os({ metadata: { component: { name: "example/ubi9:1" } }, components: [entry("rocky", "9.4")] })?.name).toBe("Rocky Linux");
  });

  it("reads the image labels Trivy writes into SPDX", () => {
    const image = (extra: object) => ({ packages: [{ name: "redhat", versionInfo: "9.9", primaryPackagePurpose: "OPERATING-SYSTEM" }, { name: "example/app", primaryPackagePurpose: "CONTAINER", ...extra }] });
    const ubi = { name: "Red Hat UBI", version: "9.9" };
    expect(os(image({ attributionTexts: ["ImageID: x", "Labels:com.redhat.component: ubi9-minimal-container"] }))).toEqual(ubi);
    expect(os(image({ annotations: [{ comment: "Labels:com.redhat.component: ubi9-minimal-container" }] }))).toEqual(ubi);
    expect(os(image({ attributionTexts: ["Labels:com.redhat.component: other-container"] }))?.name).toBe("Red Hat Enterprise Linux");
  });

  it("says why there is no OS, when the document tells", () => {
    const label = (...purls: string[]) => sbomOsLabel(JSON.stringify({ packages: purls.map((p) => ({ externalRefs: [{ referenceLocator: p }] })) }));
    expect(label("pkg:golang/x@1", "pkg:generic/busybox@1.36.1")).toEqual({ text: "BusyBox 1.36.1 (no Linux distribution)", found: false });
    expect(label("pkg:generic/busybox")).toEqual({ text: "BusyBox (no Linux distribution)", found: false });
    expect(label("pkg:golang/x@1", "pkg:oci/app@sha256")).toEqual({ text: "no OS packages in the SBOM", found: false });
    expect(label("pkg:rpm/x/bash@5", "pkg:generic/busybox@1")).toEqual({ text: "not stated in the SBOM", found: false });
    expect(label()).toEqual({ text: "not stated in the SBOM", found: false });
    expect(label("pkg:rpm/rocky/a@1?distro=rocky-9.5")).toEqual({ text: "Rocky Linux 9.5", found: true });
  });

  it("is null when the document does not say", () => {
    expect(os({ components: [{ purl: "pkg:golang/x@1" }] })).toBeNull();
    expect(sbomOs("not json")).toBeNull();
    expect(sbomOs("null")).toBeNull();
  });
});
