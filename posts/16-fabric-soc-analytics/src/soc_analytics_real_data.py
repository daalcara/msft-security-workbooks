# SOC Analytics demo - Part 2: real Microsoft Sentinel data in Microsoft Fabric (Spark, MLflow, threat intel)
#
# What it is:
#   A Microsoft Fabric PySpark notebook exported as a script. It reads real Sentinel / Log Analytics
#   tables replicated into OneLake by a Mirrored Azure Monitor item (no ETL, no extra storage cost),
#   runs detections over Microsoft Graph activity, workload identities and non-interactive sign-ins,
#   correlates Azure Activity with workload identities, scores hourly Graph activity with an
#   Isolation Forest tracked in MLflow, and enriches all observed IPs with public threat intel feeds.
#
#   Delta tables written to the lakehouse:
#     soc_detections_real, soc_anomalies_real, ti_ioc_feed, soc_ioc_matches, soc_ioc_coverage
#
# Prerequisites:
#   - A Microsoft Fabric workspace with a Lakehouse containing shortcuts to a Mirrored Azure Monitor
#     item that replicates your Sentinel Log Analytics workspace, for these tables:
#       SigninLogs, AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs,
#       AADManagedIdentitySignInLogs, AuditLogs, AzureActivity, MicrosoftGraphActivityLogs,
#       OfficeActivity, SentinelHealth, SentinelAudit, Usage, Watchlist, NSPAccessLogs
#     (the cells tolerate empty or missing tables; the core ones are MicrosoftGraphActivityLogs,
#     the AAD*SignInLogs tables, SigninLogs, AzureActivity and Usage).
#   - Attach that Lakehouse to the notebook as the default lakehouse.
#   - Outbound internet access from the Spark session to download the public threat intel feeds
#     (downloads only: no tenant IP leaves Fabric).
#
# Usage:
#   Import into a Fabric notebook (or run cell by cell) and execute top to bottom; later cells reuse
#   'real', 'graph', 'app_names', 'SENSITIVE', 'rdet', 'workload' and 'real_detections' defined in
#   earlier cells. 'spark' and 'display' are Fabric notebook globals.

# %%
# 6) Inventory of the real Sentinel tables (shortcuts to the mirror) and schema of the two we use
from pyspark.sql import functions as F

mirror_tables = ["SigninLogs", "AADNonInteractiveUserSignInLogs", "AADServicePrincipalSignInLogs", "AADManagedIdentitySignInLogs",
                 "AuditLogs", "AzureActivity", "MicrosoftGraphActivityLogs", "OfficeActivity", "SentinelHealth", "SentinelAudit",
                 "Usage", "Watchlist", "NSPAccessLogs"]
inv = []
for t in mirror_tables:
    try:
        r = spark.table(t).agg(F.count("*").alias("n"), F.min(F.col("TimeGenerated").cast("timestamp")).alias("first"),
                               F.max(F.col("TimeGenerated").cast("timestamp")).alias("last")).first()
        inv.append((t, r["n"], r["first"], r["last"]))
    except Exception as e:
        inv.append((t, -1, None, None))
        print(f"{t}: {str(e)[:150]}")
display(spark.createDataFrame(inv, "table string, rows long, first_event timestamp, last_event timestamp").orderBy(F.desc("rows")))

for t in ["SigninLogs", "AzureActivity"]:
    print(t, "->", ", ".join(f"{f.name}:{f.dataType.simpleString()}" for f in spark.table(t).schema.fields))

# %%
# 7) Load the real telemetry into memory (shortcuts to the mirror) and list the available columns
import time
from pyspark.sql import functions as F

real_tables = ["MicrosoftGraphActivityLogs", "AADServicePrincipalSignInLogs", "AADManagedIdentitySignInLogs",
               "AADNonInteractiveUserSignInLogs", "SigninLogs", "AzureActivity", "Usage", "SentinelHealth"]
real = {}
for t in real_tables:
    t0 = time.time()
    real[t] = spark.table(t).cache()
    print(f"{t:32s} {real[t].count():>9,d} rows   {time.time() - t0:5.1f} s")

for t in ["MicrosoftGraphActivityLogs", "AADServicePrincipalSignInLogs", "AADManagedIdentitySignInLogs",
          "AADNonInteractiveUserSignInLogs", "Usage", "SentinelHealth"]:
    print("\n" + t, "->", ", ".join(f.name for f in real[t].schema.fields if not f.name.startswith("_")))

# %%
# 8) Exploring the real telemetry: ingestion, Microsoft Graph activity and workload identities
import matplotlib.pyplot as plt

GUID = r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"

# Readable name for each AppId from the sign-ins (non-interactive users, service principals and managed identities)
app_names = (real["AADNonInteractiveUserSignInLogs"].select("AppId", F.col("AppDisplayName").alias("app"))
             .unionByName(real["AADServicePrincipalSignInLogs"].select("AppId", F.col("ServicePrincipalName").alias("app")))
             .unionByName(real["AADManagedIdentitySignInLogs"].select("AppId", F.col("ServicePrincipalName").alias("app")))
             .where(F.col("app").isNotNull() & (F.col("app") != "")).dropDuplicates(["AppId"]))

graph = (real["MicrosoftGraphActivityLogs"]
         .withColumn("status", F.col("ResponseStatusCode").cast("int"))
         .withColumn("endpoint", F.concat_ws("/", F.slice(F.split(F.regexp_replace(
             F.regexp_extract("RequestUri", r"graph\.microsoft\.com/[^/]+/([^?]*)", 1), GUID, "{id}"), "/"), 1, 3))))

print("Ingestion by table (Usage, cumulative GB)")
ingest = (real["Usage"].groupBy("DataType")
          .agg(F.round(F.sum("Quantity") / 1024, 3).alias("GB"),
               F.max(F.lower(F.col("IsBillable").cast("string")) == "true").alias("billable"))
          .orderBy(F.desc("GB")))
display(ingest.limit(10))

print("Microsoft Graph: most active applications")
top_apps = (graph.groupBy("AppId")
            .agg(F.count("*").alias("requests"), F.countDistinct("IPAddress").alias("ips"),
                 F.round(100 * F.avg((F.col("status") >= 400).cast("int")), 1).alias("pct_errors"),
                 F.sum(F.col("RequestMethod").isin("POST", "PATCH", "PUT", "DELETE").cast("int")).alias("writes"))
            .join(app_names, "AppId", "left").orderBy(F.desc("requests")))
display(top_apps.limit(10))

print("Microsoft Graph: most called endpoints")
display(graph.groupBy("RequestMethod", "endpoint")
        .agg(F.count("*").alias("requests"), F.countDistinct("AppId").alias("apps"))
        .orderBy(F.desc("requests")).limit(10))

print("Service principals: sign-ins and failures")
display(real["AADServicePrincipalSignInLogs"].groupBy("ServicePrincipalName")
        .agg(F.count("*").alias("signins"), F.sum((F.col("ResultType").cast("string") != "0").cast("int")).alias("failed"),
             F.countDistinct("IPAddress").alias("ips"), F.countDistinct("ResourceDisplayName").alias("resources"))
        .orderBy(F.desc("signins")).limit(10))

daily = (graph.groupBy(F.to_date("TimeGenerated").alias("day"))
         .agg(F.count("*").alias("requests"), F.sum((F.col("status") >= 400).cast("int")).alias("errors"))
         .orderBy("day").toPandas())
top = ingest.limit(8).toPandas()

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 4))
ax1.plot(daily["day"], daily["requests"], color="#0f6cbd", label="requests")
ax1.plot(daily["day"], daily["errors"], color="crimson", label="errors (HTTP >= 400)")
ax1.set_title("Microsoft Graph: requests per day")
ax1.legend()
ax1.tick_params(axis="x", rotation=30)
ax2.barh(top["DataType"], top["GB"], color="#0f6cbd")
ax2.invert_yaxis()
ax2.set_title("Cumulative ingestion by table (GB)")
plt.tight_layout()
plt.show()

# %%
# 9) Detections over the real telemetry: Microsoft Graph, workload identities and non-interactive sign-ins
from pyspark.sql import Window

def rdet(df, name, mitre, severity, entity, first_seen, events, detail):
    return df.select(F.lit(name).alias("detection"), F.lit(mitre).alias("mitre"), F.lit(severity).alias("severity"),
                     entity.alias("entity"), first_seen.cast("timestamp").alias("first_seen"),
                     events.cast("long").alias("events"), detail.cast("string").alias("detail"))

# D1) Bursts of 401/403 errors in Graph: >= 10 in 10 minutes from the same application and IP
bursts = (graph.where(F.col("status").isin(401, 403))
          .groupBy("AppId", "IPAddress", F.window("TimeGenerated", "10 minutes").alias("w"))
          .agg(F.count("*").alias("n")).where(F.col("n") >= 10))
d1 = rdet(bursts.groupBy("AppId", "IPAddress").agg(F.sum("n").alias("events"), F.count("*").alias("windows"), F.min("w.start").alias("first_seen")),
          "Graph: 401/403 error bursts", "T1087.004", "Medium", F.concat_ws(" @ ", "AppId", "IPAddress"),
          F.col("first_seen"), F.col("events"), F.concat(F.col("windows").cast("string"), F.lit(" 10-min windows")))

# D2) New IP (/24 network not seen before) in the last 24 h for an application with a stable history
g = (graph.where(F.col("IPAddress").isNotNull())
     .withColumn("net", F.regexp_extract("IPAddress", r"^(\d+\.\d+\.\d+)\.", 1))
     .crossJoin(graph.agg(F.max("TimeGenerated").alias("end")))
     .withColumn("recent", F.col("TimeGenerated") >= F.col("end") - F.expr("INTERVAL 1 DAY")))
prev = g.where(~F.col("recent"))
base = prev.groupBy("AppId").agg(F.count("*").alias("previous"), F.countDistinct("net").alias("networks"))
recent = (g.where(F.col("recent")).groupBy("AppId", "IPAddress", "net")
          .agg(F.count("*").alias("events"), F.min("TimeGenerated").alias("first_seen")))
new_ip = (recent.join(prev.select("AppId", "net").distinct(), ["AppId", "net"], "left_anti")
          .join(base, "AppId").where((F.col("previous") >= 500) & (F.col("networks") <= 20)))
d2 = rdet(new_ip, "Graph: new IP for a regular app", "T1078.004", "Medium", F.concat_ws(" @ ", "AppId", "IPAddress"),
          F.col("first_seen"), F.col("events"), F.concat(F.lit("app with "), F.col("networks").cast("string"), F.lit(" previous /24 networks")))

# D3) Graph writes on sensitive objects (apps, service principals, roles, consents, MFA...)
SENSITIVE = r"^(applications|servicePrincipals|oauth2PermissionGrants|appRoleAssignments|roleManagement|directoryRoles|policies|identity/conditionalAccess)|addPassword|addKey|authenticationMethods"
writes = graph.where(F.col("RequestMethod").isin("POST", "PATCH", "PUT", "DELETE") & F.col("endpoint").rlike(SENSITIVE))
d3 = rdet(writes.groupBy("AppId", "IPAddress", "RequestMethod", "endpoint").agg(F.count("*").alias("events"), F.min("TimeGenerated").alias("first_seen")),
          "Graph: writes on sensitive objects", "T1098", "High", F.concat_ws(" @ ", "AppId", "IPAddress"),
          F.col("first_seen"), F.col("events"), F.concat_ws(" ", "RequestMethod", "endpoint"))

# D4) Service principals and managed identities with failed authentication
cols = ["TimeGenerated", "ServicePrincipalName", "ServicePrincipalId", "AppId", "IPAddress", "ResultType", "ResultDescription", "ResourceDisplayName"]
workload = (real["AADServicePrincipalSignInLogs"].select(*cols, F.lit("Service principal").alias("type"))
            .unionByName(real["AADManagedIdentitySignInLogs"].select(*cols, F.lit("Managed identity").alias("type"))))
fail_wl = workload.where(F.col("ResultType").cast("string") != "0")
d4 = rdet(fail_wl.groupBy("type", "ServicePrincipalName", "IPAddress", "ResultType")
          .agg(F.count("*").alias("events"), F.min("TimeGenerated").alias("first_seen"), F.first("ResultDescription").alias("desc")),
          "Workload identity: failed authentication", "T1078.004", "Medium", F.concat_ws(" @ ", "ServicePrincipalName", "IPAddress"),
          F.col("first_seen"), F.col("events"), F.concat_ws(": ", F.concat(F.lit("AADSTS"), F.col("ResultType")), F.col("desc")))

# D5) Failed non-interactive sign-ins: password spray (>= 10 users from one IP in 10 min) and repeated failures (>= 10)
ni = real["AADNonInteractiveUserSignInLogs"].where(F.col("ResultType").cast("string") != "0")
spray_ni = (ni.groupBy("IPAddress", F.window("TimeGenerated", "10 minutes").alias("w"))
            .agg(F.countDistinct("UserPrincipalName").alias("users"), F.count("*").alias("attempts")).where(F.col("users") >= 10))
d5a = rdet(spray_ni, "Password spray (non-interactive)", "T1110.003", "High", F.col("IPAddress"), F.col("w.start"), F.col("attempts"),
           F.concat(F.col("users").cast("string"), F.lit(" distinct users")))
rep_ni = (ni.groupBy("UserPrincipalName", "IPAddress", "AppDisplayName", "ResultType")
          .agg(F.count("*").alias("events"), F.min("TimeGenerated").alias("first_seen"), F.first("ResultDescription").alias("desc"))
          .where(F.col("events") >= 10))
d5b = rdet(rep_ni, "Repeated failures in non-interactive sign-ins", "T1110", "Medium", F.concat_ws(" <- ", "UserPrincipalName", "IPAddress"),
           F.col("first_seen"), F.col("events"), F.concat_ws(": ", F.col("AppDisplayName"), F.concat(F.lit("AADSTS"), F.col("ResultType")), F.col("desc")))

# D6) Hourly Graph volume spikes (mean + 3 standard deviations)
hourly = graph.groupBy(F.date_trunc("hour", "TimeGenerated").alias("hour")).agg(F.count("*").alias("n"))
st = hourly.agg(F.avg("n").alias("mu"), F.stddev("n").alias("sd")).first()
d6 = rdet(hourly.where(F.col("n") > st["mu"] + 3 * st["sd"]), "Graph: anomalous volume spike", "T1119", "Low", F.lit("Microsoft Graph"),
          F.col("hour"), F.col("n"), F.concat(F.lit("z = "), F.round((F.col("n") - F.lit(st["mu"])) / F.lit(st["sd"]), 1).cast("string")))

real_detections = d1
for d in (d2, d3, d4, d5a, d5b, d6):
    real_detections = real_detections.unionByName(d)
real_detections = real_detections.cache()
print(f"{real_detections.count()} findings in total")
display(real_detections.groupBy("detection", "severity", "mitre").agg(F.count("*").alias("findings"), F.sum("events").alias("events"))
        .orderBy(F.desc("findings")))

top = (real_detections.withColumn("rn", F.row_number().over(Window.partitionBy("detection").orderBy(F.desc("events"))))
       .where("rn <= 2").drop("rn").orderBy("detection", F.desc("events")))
print(top.toPandas().to_string(index=False))

# %%
# 10) Azure Activity <-> workload identity correlation and persistence to the Delta table 'soc_detections_real'
import matplotlib.pyplot as plt

# Privileged Azure operations by operation name (the first matching rule wins)
RULES = [
    (r"ROLEASSIGNMENTS/WRITE|ROLEDEFINITIONS/WRITE|ELEVATEACCESS", "Role assignment or access elevation", "T1098.003", "High"),
    (r"DIAGNOSTICSETTINGS/DELETE|OPERATIONALINSIGHTS/WORKSPACES/DELETE", "Deletion of logs or diagnostic settings", "T1562.008", "High"),
    (r"KEYVAULT/VAULTS/(WRITE|DELETE|ACCESSPOLICIES)", "Key Vault change", "T1555.006", "High"),
    (r"/LIST(KEYS|ACCOUNTSAS|SERVICESAS|SAS|CONNECTIONSTRING)", "Key or SAS read", "T1552", "Medium"),
    (r"MICROSOFT\.SECURITY/.*/DELETE", "Security configuration deletion", "T1562.001", "Medium"),
    (r"MICROSOFT\.SECURITY/.*/WRITE", "Security configuration change", "T1562.001", "Low"),
]
rule = None
for pat, category, mitre, sev in RULES:
    s = F.struct(F.lit(category).alias("category"), F.lit(mitre).alias("mitre"), F.lit(sev).alias("severity"))
    rule = F.when(F.col("op").rlike(pat), s) if rule is None else rule.when(F.col("op").rlike(pat), s)

aa = (real["AzureActivity"]
      .select("TimeGenerated", "Caller", "CallerIpAddress", "OperationNameValue", "ActivityStatusValue", "CategoryValue")
      .withColumn("op", F.upper("OperationNameValue")).withColumn("status", F.upper("ActivityStatusValue"))
      .withColumn("rule", rule).withColumn("caller_id", F.lower("Caller")))

# Caller (object id) -> identity known from its successful sign-ins (service principals and managed identities)
ident = (workload.where(F.col("ResultType").cast("string") == "0")
         .groupBy(F.lower("ServicePrincipalId").alias("caller_id"))
         .agg(F.first("ServicePrincipalName", ignorenulls=True).alias("identity"), F.first("type").alias("type"),
              F.count("*").alias("signins"), F.collect_set("IPAddress").alias("ips")))
aa_id = aa.join(ident, "caller_id", "left")
done = F.col("status").isin("SUCCESS", "SUCCEEDED")
fail = F.col("status").isin("FAILURE", "FAILED")
act = aa_id.where(done | fail)
who = F.coalesce("identity", "Caller")

corr = (aa_id.select("Caller", F.coalesce("identity", F.lit("(no sign-ins in the logs)")).alias("identity"),
                     F.coalesce("type", F.lit("-")).alias("type"), F.coalesce("signins", F.lit(0)).alias("signins"),
                     "OperationNameValue", "status", "rule")
        .groupBy("Caller", "identity", "type", "signins")
        .agg(F.count("*").alias("ops"), F.sum(F.when(fail, 1).otherwise(0)).alias("failed"),
             F.sum(F.when(F.col("rule").isNotNull() & (done | fail), 1).otherwise(0)).alias("privileged"),
             F.concat_ws(", ", F.slice(F.collect_set(F.regexp_replace("OperationNameValue", "^(?i)MICROSOFT\\.", "")), 1, 3)).alias("operations"))
        .orderBy(F.desc("ops")))
print(corr.toPandas().to_string(index=False))

a1 = rdet(act.where(F.col("rule").isNotNull()).groupBy("Caller", "identity", "rule", "status")
          .agg(F.count("*").alias("events"), F.min("TimeGenerated").alias("first_seen")),
          "Azure: privileged operation", F.col("rule.mitre"), F.col("rule.severity"), who, F.col("first_seen"), F.col("events"),
          F.concat(F.col("rule.category"), F.lit(" ("), F.lower("status"), F.lit(")")))
a2 = rdet(act.where(fail).groupBy("Caller", "identity", "OperationNameValue")
          .agg(F.count("*").alias("events"), F.min("TimeGenerated").alias("first_seen")).where("events >= 3"),
          "Azure: repeated failed operations", "T1078.004", "Low", who, F.col("first_seen"), F.col("events"), F.col("OperationNameValue"))
# Service principals only: for managed identities the token IP and the ARM call IP differ by design
a3 = rdet(act.where((F.col("type") == "Service principal") & (F.coalesce("CallerIpAddress", F.lit("")) != "") & ~F.expr("array_contains(ips, CallerIpAddress)"))
          .groupBy("identity", "CallerIpAddress", "signins").agg(F.count("*").alias("events"), F.min("TimeGenerated").alias("first_seen")),
          "Azure: operation IP not seen in the identity's sign-ins", "T1550.001", "Low", F.col("identity"), F.col("first_seen"), F.col("events"),
          F.concat(F.lit("IP "), F.col("CallerIpAddress"), F.lit(" vs "), F.col("signins").cast("string"), F.lit(" successful sign-ins")))
az = a1.unionByName(a2).unionByName(a3)

(real_detections.unionByName(az).write.mode("overwrite").option("overwriteSchema", "true").format("delta").saveAsTable("soc_detections_real"))
summary_real = spark.table("soc_detections_real")
print(f"soc_detections_real: {summary_real.count()} findings ({az.count()} from Azure Activity)")
display(summary_real.orderBy(F.expr("CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END"), F.desc("events")))

by_sev = summary_real.groupBy("severity").count().toPandas()
by_det = summary_real.groupBy("detection").agg(F.count("*").alias("findings")).toPandas().sort_values("findings")
colors = {"Critical": "#a4262c", "High": "#d13438", "Medium": "#f7630c", "Low": "#8a8886"}
by_sev = by_sev.set_index("severity").reindex([s for s in colors if s in set(by_sev["severity"])]).reset_index()
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 4))
ax1.bar(by_sev["severity"], by_sev["count"], color=[colors[s] for s in by_sev["severity"]])
ax1.set_title("Findings on real telemetry, by severity")
ax2.barh(by_det["detection"], by_det["findings"], color="#0078d4")
ax2.set_title("Findings by detection")
plt.tight_layout()
plt.show()

# %%
# 11) Machine learning: Microsoft Graph activity anomalies (Isolation Forest + MLflow)
import mlflow
import mlflow.sklearn
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from mlflow.models import infer_signature
from sklearn.ensemble import IsolationForest

WRITE = F.col("RequestMethod").isin("POST", "PATCH", "PUT", "DELETE")
FEATURES = ["requests", "ips", "endpoints", "pct_errors", "pct_writes", "sensitive_writes", "auth_errors"]
LOG_FEATURES = ["requests", "ips", "endpoints", "sensitive_writes", "auth_errors"]
MIN_HOURS = 24        # only applications with enough history to have their own baseline
CONTAMINATION = 0.01  # expected share of anomalous hours

# One row per application and hour with the footprint of its Graph activity
hourly = (graph.groupBy("AppId", F.date_trunc("hour", "TimeGenerated").alias("hour"))
          .agg(F.count("*").alias("requests"), F.countDistinct("IPAddress").alias("ips"), F.countDistinct("endpoint").alias("endpoints"),
               F.avg((F.col("status") >= 400).cast("double")).alias("pct_errors"), F.avg(WRITE.cast("double")).alias("pct_writes"),
               F.sum((WRITE & F.col("endpoint").rlike(SENSITIVE)).cast("int")).alias("sensitive_writes"),
               F.sum(F.col("status").isin(401, 403).cast("int")).alias("auth_errors")))
pdf = hourly.toPandas()
pdf["hour"] = pd.to_datetime(pdf["hour"])
pdf = pdf[pdf.groupby("AppId")["hour"].transform("count") >= MIN_HOURS].reset_index(drop=True)
print(f"{len(pdf):,} application-hour rows from {pdf['AppId'].nunique()} applications with >= {MIN_HOURS} hours of activity")

# Per-application baseline: each hour is measured against the median and interquartile range of its own application
X = pdf[FEATURES].astype(float)
X[LOG_FEATURES] = np.log1p(X[LOG_FEATURES])
Z = pd.DataFrame(0.0, index=X.index, columns=FEATURES)
for _, idx in X.groupby(pdf["AppId"]).groups.items():
    part = X.loc[idx]
    Z.loc[idx] = ((part - part.median()) / np.maximum(part.quantile(0.75) - part.quantile(0.25), 0.25)).clip(-20, 20)

params = {"n_estimators": 300, "contamination": CONTAMINATION, "random_state": 42}
mlflow.set_experiment("SOC-Graph-Anomalies")
with mlflow.start_run(run_name="isolation-forest-graph-hourly") as run:
    model = IsolationForest(**params).fit(Z)
    score = -model.score_samples(Z)  # higher score = more anomalous
    is_anom = model.predict(Z) == -1
    mlflow.log_params({**params, "features": ",".join(FEATURES), "min_active_hours": MIN_HOURS})
    mlflow.log_metrics({"app_hours": len(Z), "apps": int(pdf["AppId"].nunique()), "anomalies": int(is_anom.sum()),
                        "score_threshold": float(score[is_anom].min()), "score_max": float(score.max())})
    mlflow.sklearn.log_model(model, artifact_path="model", signature=infer_signature(Z, score))
    run_id = run.info.run_id
print(f"MLflow: run {run_id} in the 'SOC-Graph-Anomalies' experiment")

# Explainable result: the feature with the largest deviation from the application's baseline
res = pdf.copy()
res["anomaly_score"] = score.round(4)
res["is_anomaly"] = is_anom
res["driver"] = [f"{c} (z={Z.at[i, c]:+.1f})" for i, c in Z.abs().idxmax(axis=1).items()]
names = app_names.toPandas().set_index("AppId")["app"]
res["app_name"] = res["AppId"].map(names).fillna(res["AppId"].str[:8])
cols = ["hour", "AppId", "app_name"] + FEATURES + ["anomaly_score", "is_anomaly", "driver"]
spark.createDataFrame(res[cols]).write.mode("overwrite").option("overwriteSchema", "true").format("delta").saveAsTable("soc_anomalies_real")

worst = res[res["is_anomaly"]].sort_values("anomaly_score", ascending=False)
print(f"soc_anomalies_real: {len(res):,} hours scored, {len(worst)} anomalous (threshold {score[is_anom].min():.3f})")
print(worst.head(12)[["hour", "app_name", "requests", "ips", "endpoints", "pct_errors", "pct_writes",
                      "sensitive_writes", "auth_errors", "anomaly_score", "driver"]].round(2).to_string(index=False))

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 4))
ax1.scatter(res.loc[~res["is_anomaly"], "hour"], res.loc[~res["is_anomaly"], "requests"], s=6, color="#a19f9d", label="normal")
ax1.scatter(worst["hour"], worst["requests"], s=28, color="crimson", label="anomalous")
ax1.set_yscale("log")
ax1.set_title("Graph requests by application and hour")
ax1.legend()
ax1.tick_params(axis="x", rotation=30)
by_app = worst.groupby("app_name").size().sort_values().tail(8)
ax2.barh(by_app.index, by_app.values, color="#0078d4")
ax2.set_title("Anomalous hours by application")
plt.tight_layout()
plt.show()

# %%
# 12) Threat Intelligence: indicators (IOCs) from public feeds matched against the IPs in the real telemetry
import bisect
import ipaddress
import json
import time
from datetime import datetime, timezone

import matplotlib.pyplot as plt
import pandas as pd
import requests

# Public IP feeds. Downloads only: no tenant IP leaves Fabric towards third parties
FEEDS = [
    ("Tor exit nodes", "https://check.torproject.org/torbulkexitlist", "Anonymization (Tor)", "Medium", "T1090.003"),
    ("Feodo Tracker", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "Botnet C2", "High", "T1071"),
    ("Emerging Threats", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "Compromised host", "High", "T1584"),
    ("Spamhaus DROP", "https://www.spamhaus.org/drop/drop_v4.json", "Criminal network range", "High", "T1583"),
    ("IPsum (level 3)", "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt", "IP on 3 or more blocklists", "Medium", "T1595"),
]
HEADERS = {"User-Agent": "Mozilla/5.0 (SOC-Analytics-Demo; Microsoft Fabric notebook)"}


def parse_feed(text):
    """Read single IPs or CIDR ranges (plain text or one JSON object per line); discard non-public IPs."""
    nets = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        if line[0] == "{":
            try:
                item = json.loads(line)
            except ValueError:
                continue
            token = item.get("cidr") or item.get("ip")
            if not token:
                continue
        else:
            token = line.replace(",", " ").split()[0]
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        if net.network_address.is_global:
            nets.append(net)
    return nets


class IocIndex:
    """Look up an IP among exact indicators (dictionary) and CIDR ranges (binary search)."""

    def __init__(self, entries):
        self.single, ranges = {}, {4: [], 6: []}
        for net, meta in entries:
            if net.num_addresses == 1:
                self.single.setdefault(net.network_address, []).append(meta)
            else:
                ranges[net.version].append((int(net.network_address), int(net.broadcast_address), meta))
        self.ranges = {v: sorted(r, key=lambda x: x[0]) for v, r in ranges.items()}
        self.starts = {v: [r[0] for r in rs] for v, rs in self.ranges.items()}

    def lookup(self, ip):
        hits = list(self.single.get(ip, []))
        pos = bisect.bisect_right(self.starts[ip.version], int(ip)) - 1
        for j in range(pos, max(pos - 4, -1), -1):
            start, end, meta = self.ranges[ip.version][j]
            if start <= int(ip) <= end:
                hits.append(meta)
        return hits


def to_ip(value):
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    return ip.ipv4_mapped if getattr(ip, "ipv4_mapped", None) else ip


# 1) Download and normalize the feeds (each feed fails in isolation)
entries, report = [], []
for name, url, category, severity, mitre in FEEDS:
    t0 = time.time()
    try:
        resp = requests.get(url, headers=HEADERS, timeout=30)
        resp.raise_for_status()
        nets = parse_feed(resp.text)
        status = "OK" if nets else "no indicators"
    except Exception as e:
        nets, status = [], f"ERROR {type(e).__name__}: {str(e)[:70]}"
    entries += [(n, (name, category, severity, mitre)) for n in nets]
    report.append((name, len(nets), status, round(time.time() - t0, 1)))
feeds_df = pd.DataFrame(report, columns=["feed", "indicators", "status", "seconds"])
print(feeds_df.to_string(index=False))
n_cidr = sum(1 for n, _ in entries if n.num_addresses > 1)
print(f"\nIndicators loaded: {len(entries):,} ({n_cidr:,} CIDR ranges)")

# 2) IPs observed in the real telemetry, by source and identity
def per_source(df, ip_col, identity, source):
    return (df.where(F.col(ip_col).isNotNull() & (F.col(ip_col) != ""))
            .groupBy(F.col(ip_col).alias("ip"), identity.alias("identity"))
            .agg(F.count("*").alias("events"), F.min("TimeGenerated").alias("first_seen"), F.max("TimeGenerated").alias("last_seen"))
            .withColumn("source", F.lit(source)))

graph_named = graph.join(F.broadcast(app_names), "AppId", "left")
observed = (per_source(graph_named, "IPAddress", F.coalesce("app", "AppId"), "Microsoft Graph")
            .unionByName(per_source(real["AADServicePrincipalSignInLogs"], "IPAddress", F.col("ServicePrincipalName"), "Service principal sign-ins"))
            .unionByName(per_source(real["AADManagedIdentitySignInLogs"], "IPAddress", F.col("ServicePrincipalName"), "Managed identity sign-ins"))
            .unionByName(per_source(real["AADNonInteractiveUserSignInLogs"], "IPAddress", F.col("UserPrincipalName"), "Non-interactive sign-ins"))
            .unionByName(per_source(real["SigninLogs"], "IPAddress", F.col("UserPrincipalName"), "Interactive sign-ins"))
            .unionByName(per_source(real["AzureActivity"], "CallerIpAddress", F.col("Caller"), "Azure Activity")))
seen = observed.toPandas()
seen["ipobj"] = seen["ip"].map(to_ip)
n_invalid = int(seen["ipobj"].isna().sum())
seen = seen[seen["ipobj"].notna()].reset_index(drop=True)
print(f"Unique verified IPs: {seen['ip'].nunique():,} (invalid discarded: {n_invalid})")

# 3) Match against the indicators and self-test the matcher (exact IP, CIDR range and clean IP, using TEST-NET addresses)
index = IocIndex(entries)
probe = IocIndex([(ipaddress.ip_network("192.0.2.55/32"), ("TEST", "-", "-", "-")),
                  (ipaddress.ip_network("198.51.100.0/24"), ("TEST", "-", "-", "-"))])
test_ok = [bool(probe.lookup(ipaddress.ip_address(x))) for x in ("192.0.2.55", "198.51.100.200", "203.0.113.9")] == [True, True, False]
print("Matcher self-test:", "OK" if test_ok else "FAILED")

found = [(ip, *meta) for ip, obj in seen.drop_duplicates("ip")[["ip", "ipobj"]].itertuples(index=False) for meta in index.lookup(obj)]
cols = ["ip", "feed", "category", "severity", "mitre", "source", "events", "identities", "first_seen", "last_seen"]
if found:
    hits = (seen.merge(pd.DataFrame(found, columns=["ip", "feed", "category", "severity", "mitre"]), on="ip")
            .groupby(["ip", "feed", "category", "severity", "mitre", "source"], as_index=False)
            .agg(events=("events", "sum"), identities=("identity", lambda s: ", ".join(sorted(set(map(str, s)))[:5])),
                 first_seen=("first_seen", "min"), last_seen=("last_seen", "max"))[cols])
    print(f"\n{hits['ip'].nunique()} IPs match indicators:")
    print(hits.sort_values(["severity", "events"], ascending=[True, False]).to_string(index=False))
else:
    hits = pd.DataFrame(columns=cols)
    print("\nNo matches: no observed IP appears in the public feeds (expected in a demo tenant without real attacks).")

coverage = seen.groupby("source").agg(unique_ips=("ip", "nunique"), events=("events", "sum")).reset_index()
coverage["ips_with_match"] = coverage["source"].map(hits.groupby("source")["ip"].nunique()).fillna(0).astype(int)
print()
print(coverage.sort_values("unique_ips", ascending=False).to_string(index=False))

# 4) Persist to Delta
ioc_rows = [(m[0], m[1], m[2], m[3], str(n.network_address) if n.num_addresses == 1 else str(n), "ip" if n.num_addresses == 1 else "cidr")
            for n, m in entries]
match_rows = [(r.ip, r.feed, r.category, r.severity, r.mitre, r.source, int(r.events), r.identities,
               r.first_seen.to_pydatetime(), r.last_seen.to_pydatetime()) for r in hits.itertuples(index=False)]
cov_rows = [(r.source, int(r.unique_ips), int(r.ips_with_match), int(r.events)) for r in coverage.itertuples(index=False)]
tables = {
    "ti_ioc_feed": spark.createDataFrame(ioc_rows, "feed string, category string, severity string, mitre string, ioc string, ioc_type string")
                        .withColumn("loaded_at", F.current_timestamp()),
    "soc_ioc_matches": spark.createDataFrame(match_rows, "ip string, feed string, category string, severity string, mitre string, source string, "
                                                         "events long, identities string, first_seen timestamp, last_seen timestamp")
                            .withColumn("detected_at", F.current_timestamp()),
    "soc_ioc_coverage": spark.createDataFrame(cov_rows, "source string, unique_ips long, ips_with_match long, events long"),
}
for table, df in tables.items():
    df.write.mode("overwrite").option("overwriteSchema", "true").format("delta").saveAsTable(table)
    print(f"{table}: {spark.table(table).count():,} rows")

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 4))
ax1.barh(feeds_df["feed"], feeds_df["indicators"], color=["#0078d4" if s == "OK" else "#a19f9d" for s in feeds_df["status"]])
ax1.invert_yaxis()
ax1.set_title("Indicators loaded per feed")
cov_plot = coverage.sort_values("unique_ips")
ax2.barh(cov_plot["source"], cov_plot["unique_ips"], color="#0078d4", label="unique verified IPs")
ax2.barh(cov_plot["source"], cov_plot["ips_with_match"], color="#d13438", label="with IOC match")
ax2.set_title(f"Matching coverage: {int(coverage['ips_with_match'].sum())} matches")
ax2.legend(loc="lower right")
plt.tight_layout()
plt.show()
