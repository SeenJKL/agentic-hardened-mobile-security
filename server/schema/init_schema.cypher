// =============================================================
//  Mobile Vulnerability Research — Neo4j Schema
//  Run once after first container start:
//    docker exec -i mvr-neo4j cypher-shell -u neo4j -p vulnlab123 < schema/init_schema.cypher
// =============================================================

// ── Constraints (unique IDs) ──────────────────────────────────
CREATE CONSTRAINT app_id IF NOT EXISTS
  FOR (a:App) REQUIRE a.appId IS UNIQUE;

CREATE CONSTRAINT component_id IF NOT EXISTS
  FOR (c:Component) REQUIRE c.componentId IS UNIQUE;

CREATE CONSTRAINT method_id IF NOT EXISTS
  FOR (m:Method) REQUIRE m.methodId IS UNIQUE;

CREATE CONSTRAINT finding_id IF NOT EXISTS
  FOR (f:Finding) REQUIRE f.findingId IS UNIQUE;

CREATE CONSTRAINT vuln_id IF NOT EXISTS
  FOR (v:Vulnerability) REQUIRE v.cweId IS UNIQUE;

CREATE CONSTRAINT obfusc_id IF NOT EXISTS
  FOR (o:Obfuscation) REQUIRE o.obfuscId IS UNIQUE;

CREATE CONSTRAINT masvs_id IF NOT EXISTS
  FOR (r:MASVSRule) REQUIRE r.ruleId IS UNIQUE;

// ── Indexes (fast lookups) ────────────────────────────────────
CREATE INDEX method_class IF NOT EXISTS
  FOR (m:Method) ON (m.className);

CREATE INDEX finding_source IF NOT EXISTS
  FOR (f:Finding) ON (f.source);

CREATE INDEX finding_obfuscated IF NOT EXISTS
  FOR (f:Finding) ON (f.obfuscated);

CREATE INDEX finding_severity IF NOT EXISTS
  FOR (f:Finding) ON (f.severity);

CREATE INDEX app_platform IF NOT EXISTS
  FOR (a:App) ON (a.platform);

// ── MASVS Mobile Top 10 2024 seed data ───────────────────────
MERGE (r:MASVSRule {ruleId: "M1"})
  SET r.name = "Improper credential usage",
      r.level = "L1", r.category = "auth";

MERGE (r:MASVSRule {ruleId: "M2"})
  SET r.name = "Inadequate supply chain security",
      r.level = "L2", r.category = "supply-chain";

MERGE (r:MASVSRule {ruleId: "M3"})
  SET r.name = "Insecure authentication / authorisation",
      r.level = "L1", r.category = "auth";

MERGE (r:MASVSRule {ruleId: "M4"})
  SET r.name = "Insufficient input / output validation",
      r.level = "L1", r.category = "injection";

MERGE (r:MASVSRule {ruleId: "M5"})
  SET r.name = "Insecure communication",
      r.level = "L1", r.category = "network";

MERGE (r:MASVSRule {ruleId: "M6"})
  SET r.name = "Inadequate privacy controls",
      r.level = "L1", r.category = "privacy";

MERGE (r:MASVSRule {ruleId: "M7"})
  SET r.name = "Insufficient binary protections",
      r.level = "L2", r.category = "binary";

MERGE (r:MASVSRule {ruleId: "M8"})
  SET r.name = "Security misconfiguration",
      r.level = "L1", r.category = "config";

MERGE (r:MASVSRule {ruleId: "M9"})
  SET r.name = "Insecure data storage",
      r.level = "L1", r.category = "storage";

MERGE (r:MASVSRule {ruleId: "M10"})
  SET r.name = "Insufficient cryptography",
      r.level = "L1", r.category = "crypto";

// ── Obfuscation technique nodes ───────────────────────────────
MERGE (o:Obfuscation {obfuscId: "rename"})
  SET o.technique = "Identifier renaming",
      o.tool = "ProGuard/R8", o.strength = "low";

MERGE (o:Obfuscation {obfuscId: "string-encrypt"})
  SET o.technique = "String encryption",
      o.tool = "DexGuard", o.strength = "medium";

MERGE (o:Obfuscation {obfuscId: "control-flow"})
  SET o.technique = "Control-flow obfuscation",
      o.tool = "OLLVM", o.strength = "high";

MERGE (o:Obfuscation {obfuscId: "packing"})
  SET o.technique = "Packing / native wrapper",
      o.tool = "Bangcle/Jiagu", o.strength = "high";

MERGE (o:Obfuscation {obfuscId: "reflection"})
  SET o.technique = "Reflection-based dispatch",
      o.tool = "Custom", o.strength = "medium";

// ── CWE Vulnerability type nodes ─────────────────────────────
MERGE (v:Vulnerability {cweId: "CWE-89"})
  SET v.name = "SQL injection", v.category = "injection";
MERGE (v:Vulnerability {cweId: "CWE-311"})
  SET v.name = "Missing encryption of sensitive data", v.category = "crypto";
MERGE (v:Vulnerability {cweId: "CWE-326"})
  SET v.name = "Inadequate encryption strength", v.category = "crypto";
MERGE (v:Vulnerability {cweId: "CWE-327"})
  SET v.name = "Broken or risky crypto algorithm", v.category = "crypto";
MERGE (v:Vulnerability {cweId: "CWE-295"})
  SET v.name = "Improper certificate validation", v.category = "network";
MERGE (v:Vulnerability {cweId: "CWE-312"})
  SET v.name = "Cleartext storage of sensitive info", v.category = "storage";
MERGE (v:Vulnerability {cweId: "CWE-532"})
  SET v.name = "Insertion of sensitive info into log", v.category = "storage";
MERGE (v:Vulnerability {cweId: "CWE-749"})
  SET v.name = "Exposed dangerous method", v.category = "ipc";
MERGE (v:Vulnerability {cweId: "CWE-94"})
  SET v.name = "Code injection via WebView", v.category = "injection";
MERGE (v:Vulnerability {cweId: "CWE-798"})
  SET v.name = "Hardcoded credentials", v.category = "auth";

// ── Link CWEs to MASVS rules ──────────────────────────────────
MATCH (v:Vulnerability {cweId:"CWE-89"}),  (r:MASVSRule {ruleId:"M4"})  MERGE (v)-[:MAPS_TO]->(r);
MATCH (v:Vulnerability {cweId:"CWE-311"}), (r:MASVSRule {ruleId:"M9"})  MERGE (v)-[:MAPS_TO]->(r);
MATCH (v:Vulnerability {cweId:"CWE-326"}), (r:MASVSRule {ruleId:"M10"}) MERGE (v)-[:MAPS_TO]->(r);
MATCH (v:Vulnerability {cweId:"CWE-327"}), (r:MASVSRule {ruleId:"M10"}) MERGE (v)-[:MAPS_TO]->(r);
MATCH (v:Vulnerability {cweId:"CWE-295"}), (r:MASVSRule {ruleId:"M5"})  MERGE (v)-[:MAPS_TO]->(r);
MATCH (v:Vulnerability {cweId:"CWE-312"}), (r:MASVSRule {ruleId:"M9"})  MERGE (v)-[:MAPS_TO]->(r);
MATCH (v:Vulnerability {cweId:"CWE-532"}), (r:MASVSRule {ruleId:"M9"})  MERGE (v)-[:MAPS_TO]->(r);
MATCH (v:Vulnerability {cweId:"CWE-749"}), (r:MASVSRule {ruleId:"M8"})  MERGE (v)-[:MAPS_TO]->(r);
MATCH (v:Vulnerability {cweId:"CWE-94"}),  (r:MASVSRule {ruleId:"M4"})  MERGE (v)-[:MAPS_TO]->(r);
MATCH (v:Vulnerability {cweId:"CWE-798"}), (r:MASVSRule {ruleId:"M1"})  MERGE (v)-[:MAPS_TO]->(r);
