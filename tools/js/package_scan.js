const fs = require("fs");
const path = require("path");

function resolvePackagePath(packageFile) {
  const resolved = path.resolve(process.cwd(), packageFile);
  const cwd = process.cwd();
  if (path.basename(resolved) !== "package.json") {
    throw new Error("Only package.json files can be scanned by this helper.");
  }
  if (resolved !== cwd && !resolved.startsWith(cwd + path.sep)) {
    throw new Error("Package path must stay inside the current project folder.");
  }
  return resolved;
}

function scanPackageJson(packageFile) {
  const target = resolvePackagePath(packageFile);
  if (!fs.existsSync(target)) {
    return [];
  }
  const data = JSON.parse(fs.readFileSync(target, "utf8"));
  const findings = [];
  for (const section of ["dependencies", "devDependencies", "optionalDependencies"]) {
    const deps = data[section] || {};
    for (const [name, version] of Object.entries(deps)) {
      const value = String(version);
      if (value === "*" || value === "latest" || value.startsWith("http:") || value.startsWith("https:") || value.startsWith("git+")) {
        findings.push({ severity: "medium", category: "dependency", name, version: value });
      }
    }
  }
  return findings;
}

if (require.main === module) {
  const requestedPackage = process.argv[2] || "package.json";
  console.log(JSON.stringify(scanPackageJson(requestedPackage), null, 2));
}

module.exports = { scanPackageJson };
