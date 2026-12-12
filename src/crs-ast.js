export function findLastCrsSetupInsertionIndex(statements) {
  let lastSetupStatement = -1;
  for (let index = 0; index < statements.length; index++) {
    if (statements[index].file === "owasp-crs/setup.conf") lastSetupStatement = index;
  }
  if (lastSetupStatement < 0) throw new Error("The CRS AST has no setup.conf statements");
  return lastSetupStatement + 1;
}
