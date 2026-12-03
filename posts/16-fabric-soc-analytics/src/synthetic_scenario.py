# SOC Analytics demo - Part 1: synthetic attack scenario (Microsoft Fabric + Spark)
#
# What it is:
#   A Microsoft Fabric PySpark notebook exported as a script. It generates Sentinel-like telemetry
#   (SigninLogs, AzureActivity) for synthetic contoso.com users with injected attacks, stores it as
#   Delta tables in a Lakehouse (OneLake), runs detections with PySpark / Spark SQL (password spray,
#   brute force, impossible travel), correlates compromised identities with privileged Azure activity
#   and writes the summary to the Delta table 'soc_detections', ready for Power BI.
#
# Prerequisites:
#   - A Microsoft Fabric workspace with a Lakehouse attached to the notebook as the default lakehouse.
#   - No real data is needed: all users, IPs and events are synthetic.
#
# Usage:
#   Import into a Fabric notebook (or run cell by cell) and execute top to bottom; every cell
#   reuses variables defined in the previous ones. 'spark' and 'display' are Fabric notebook globals.

# %%
# 1) Sentinel-like synthetic telemetry (SigninLogs + AzureActivity) with injected attacks
import random
from datetime import datetime, timedelta, timezone

random.seed(42)
now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
start = (now - timedelta(days=7)).replace(hour=0, minute=0, second=0)

first = ["ana", "luis", "marta", "carlos", "lucia", "pablo", "sofia", "javier", "elena", "diego"]
last = ["garcia", "lopez", "martin", "ruiz", "sanz", "vega"]
users = [f"{f}.{l}@contoso.com" for f in first for l in last]
home_country = {u: random.choice(["ES", "ES", "ES", "FR", "DE", "GB"]) for u in users}
home_ip = {u: f"81.{random.randint(30, 60)}.{random.randint(0, 255)}.{random.randint(1, 254)}" for u in users}
apps = ["Office 365 Exchange Online", "Microsoft Teams", "Azure Portal", "SharePoint Online"]
descriptions = {"0": "Success", "50126": "Invalid username or password"}

spray_ip, victims = "185.220.101.45", random.sample(users, 40)
brute_ip, brute_user = "45.155.205.233", "elena.ruiz@contoso.com"
travelers = [("marta.vega@contoso.com", "104.28.14.7", "US"), ("pablo.sanz@contoso.com", "103.60.22.9", "SG")]
for u, _, _ in travelers:
    home_country[u] = "ES"
t_spray, t_brute, t_travel = now - timedelta(hours=30), now - timedelta(hours=20), now - timedelta(hours=9)

signin_rows = []
def signin(ts, upn, ip, country, result):
    signin_rows.append((ts, upn, ip, country, random.choice(apps), result, descriptions[result]))

# Normal traffic: 8 days, each user from their usual country/IP, ~4% password failures
for u in users:
    for d in range(8):
        for _ in range(random.randint(4, 12)):
            ts = (start + timedelta(days=d)).replace(hour=random.randint(6, 19), minute=random.randint(0, 59), second=random.randint(0, 59))
            if ts <= now:
                signin(ts, u, home_ip[u], home_country[u], "50126" if random.random() < 0.04 else "0")

# Attack 1 - Password spray: one IP tries 2 passwords against 40 users in ~12 min and 3 accounts fall
for u in victims:
    for _ in range(2):
        signin(t_spray + timedelta(seconds=random.randint(0, 720)), u, spray_ip, "NL", "50126")
for u in victims[:3]:
    signin(t_spray + timedelta(minutes=13), u, spray_ip, "NL", "0")

# Attack 2 - Brute force: 120 failures against one account and a successful sign-in at the end
for _ in range(120):
    signin(t_brute + timedelta(seconds=random.randint(0, 900)), brute_user, brute_ip, "RU", "50126")
signin(t_brute + timedelta(minutes=16), brute_user, brute_ip, "RU", "0")

# Attack 3 - Impossible travel: sign-in from Spain and 25 min later from another continent
for u, ip, country in travelers:
    signin(t_travel, u, home_ip[u], "ES", "0")
    signin(t_travel + timedelta(minutes=25), u, ip, country, "0")

# Azure activity (AzureActivity): legitimate admins + abuse from compromised accounts
az_rows = []
def azure(ts, caller, ip, op):
    az_rows.append((ts, caller, ip, op, "Success", random.choice(["rg-prod", "rg-dev", "rg-data"])))

attacked = set(victims[:3]) | {brute_user} | {t[0] for t in travelers}
normal_ops = ["MICROSOFT.COMPUTE/VIRTUALMACHINES/START/ACTION", "MICROSOFT.COMPUTE/VIRTUALMACHINES/DEALLOCATE/ACTION",
              "MICROSOFT.RESOURCES/DEPLOYMENTS/WRITE", "MICROSOFT.WEB/SITES/WRITE", "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE"]
for u in random.sample([x for x in users if x not in attacked], 15):
    for _ in range(random.randint(20, 40)):
        azure(start + timedelta(seconds=random.randint(0, int((now - start).total_seconds()))), u, home_ip[u], random.choice(normal_ops))

for u, ip, t0 in [(victims[0], spray_ip, t_spray), (brute_user, brute_ip, t_brute), (travelers[0][0], travelers[0][1], t_travel)]:
    azure(t0 + timedelta(minutes=30), u, ip, "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE")
    for k in range(3):
        azure(t0 + timedelta(minutes=35 + k), u, ip, "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION")

# Write as Delta tables in the Lakehouse (OneLake)
spark.createDataFrame(signin_rows, "TimeGenerated timestamp, UserPrincipalName string, IPAddress string, Location string, AppDisplayName string, ResultType string, ResultDescription string") \
    .write.mode("overwrite").format("delta").saveAsTable("signin_logs")
spark.createDataFrame(az_rows, "TimeGenerated timestamp, Caller string, CallerIpAddress string, OperationNameValue string, ActivityStatusValue string, ResourceGroup string") \
    .write.mode("overwrite").format("delta").saveAsTable("azure_activity")

print("signin_logs:", spark.table("signin_logs").count(), "rows | azure_activity:", spark.table("azure_activity").count(), "rows")

# %%
# 2) Exploration with Spark SQL over the Lakehouse Delta tables: sign-ins by country
display(spark.sql("""
    SELECT Location AS country,
           COUNT(*) AS signins,
           SUM(CASE WHEN ResultType <> '0' THEN 1 ELSE 0 END) AS failures,
           ROUND(100 * SUM(CASE WHEN ResultType <> '0' THEN 1 ELSE 0 END) / COUNT(*), 1) AS failure_pct
    FROM signin_logs
    GROUP BY Location
    ORDER BY failures DESC
"""))

# Top IPs by failed attempts
display(spark.sql("""
    SELECT IPAddress, Location AS country, COUNT(DISTINCT UserPrincipalName) AS users, COUNT(*) AS failed_attempts
    FROM signin_logs
    WHERE ResultType <> '0'
    GROUP BY IPAddress, Location
    ORDER BY failed_attempts DESC
    LIMIT 10
"""))

# %%
# 3a) Detection: PASSWORD SPRAY (MITRE T1110.003) -> one IP failing against >=10 distinct users in 10 min
from pyspark.sql import functions as F

signin = spark.table("signin_logs")
failed = signin.filter("ResultType <> '0'")

spray_ips = (failed.groupBy(F.window("TimeGenerated", "10 minutes"), "IPAddress")
             .agg(F.countDistinct("UserPrincipalName").alias("users"))
             .filter("users >= 10")
             .select("IPAddress").distinct())

spray = (failed.join(spray_ips, "IPAddress")
         .groupBy("IPAddress")
         .agg(F.countDistinct("UserPrincipalName").alias("users_targeted"),
              F.count("*").alias("failed_attempts"),
              F.min("TimeGenerated").alias("first_seen"),
              F.max("TimeGenerated").alias("last_seen")))
display(spray)

# %%
# 3b) Detection: BRUTE FORCE + SUCCESSFUL SIGN-IN (MITRE T1110.001) -> >=20 failures from one IP against one account followed by a valid sign-in
ok = signin.filter("ResultType = '0'").select("IPAddress", "UserPrincipalName", F.col("TimeGenerated").alias("success_at"))

brute = (failed.groupBy("IPAddress", "UserPrincipalName")
         .agg(F.count("*").alias("failed_attempts"),
              F.min("TimeGenerated").alias("first_seen"),
              F.max("TimeGenerated").alias("last_seen"))
         .filter("failed_attempts >= 20")
         .join(ok, ["IPAddress", "UserPrincipalName"])
         .filter(F.col("success_at") > F.col("last_seen")))
display(brute)

# %%
# 3c) Detection: IMPOSSIBLE TRAVEL (MITRE T1078.004) -> two valid sign-ins of the same user at more than 900 km/h
from pyspark.sql import Window

geo = spark.createDataFrame(
    [("ES", 40.4, -3.7), ("FR", 48.9, 2.4), ("DE", 52.5, 13.4), ("GB", 51.5, -0.1),
     ("NL", 52.4, 4.9), ("RU", 55.8, 37.6), ("US", 38.9, -77.0), ("SG", 1.35, 103.8)],
    "Location string, lat double, lon double")

w = Window.partitionBy("UserPrincipalName").orderBy("TimeGenerated")
logins = (signin.filter("ResultType = '0'").join(F.broadcast(geo), "Location")
          .withColumn("prev_time", F.lag("TimeGenerated").over(w))
          .withColumn("prev_country", F.lag("Location").over(w))
          .withColumn("prev_lat", F.lag("lat").over(w))
          .withColumn("prev_lon", F.lag("lon").over(w)))

# Distance (haversine) and implied speed between two consecutive sign-ins
a = (F.sin(F.radians(F.col("lat") - F.col("prev_lat")) / 2) ** 2
     + F.cos(F.radians("prev_lat")) * F.cos(F.radians("lat")) * F.sin(F.radians(F.col("lon") - F.col("prev_lon")) / 2) ** 2)
km = 2 * 6371 * F.asin(F.sqrt(a))
hours = (F.col("TimeGenerated").cast("long") - F.col("prev_time").cast("long")) / 3600

travel = (logins.filter("prev_time IS NOT NULL AND Location <> prev_country")
          .withColumn("distance_km", F.round(km))
          .withColumn("hours", F.round(hours, 2))
          .withColumn("speed_kmh", F.round(F.when(hours > 0, km / hours)))
          .filter("speed_kmh > 900")
          .select("UserPrincipalName", "IPAddress", F.col("prev_country").alias("from_country"),
                  F.col("Location").alias("to_country"), "prev_time", "TimeGenerated", "distance_km", "hours", "speed_kmh"))
display(travel)

# %%
# 4) Correlation: compromised accounts (spray / brute force / travel) that later run privileged operations in Azure
spray_ok = (signin.filter("ResultType = '0'").join(spray_ips, "IPAddress")
            .select("UserPrincipalName", "IPAddress", F.col("TimeGenerated").alias("compromised_at"), F.lit("Password spray").alias("vector")))
brute_ok = brute.select("UserPrincipalName", "IPAddress", F.col("success_at").alias("compromised_at"), F.lit("Brute force").alias("vector"))
travel_ok = travel.select("UserPrincipalName", "IPAddress", F.col("TimeGenerated").alias("compromised_at"), F.lit("Impossible travel").alias("vector"))
compromised = spray_ok.unionByName(brute_ok).unionByName(travel_ok)

privileged = ["MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE",
              "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION",
              "MICROSOFT.KEYVAULT/VAULTS/WRITE"]
azure_ops = spark.table("azure_activity").filter(F.col("OperationNameValue").isin(privileged))

azure_hits = (azure_ops.join(compromised, azure_ops["Caller"] == compromised["UserPrincipalName"])
              .filter(F.col("TimeGenerated") >= F.col("compromised_at"))
              .groupBy("UserPrincipalName", "vector")
              .agg(F.count("*").alias("privileged_ops"),
                   F.collect_set("OperationNameValue").alias("operations"),
                   F.min("TimeGenerated").alias("first_op"))
              .orderBy(F.desc("privileged_ops")))
display(azure_hits)

# %%
# 5) Detection summary -> Delta table 'soc_detections' (ready for Power BI) + charts
import matplotlib.pyplot as plt

def det(df, name, mitre, severity, entity, first_seen, events):
    return df.select(F.lit(name).alias("detection"), F.lit(mitre).alias("mitre"), F.lit(severity).alias("severity"),
                     entity.alias("entity"), first_seen.alias("first_seen"), events.cast("long").alias("events"))

detections = (
    det(spray, "Password spray", "T1110.003", "High", F.col("IPAddress"), F.col("first_seen"), F.col("failed_attempts"))
    .unionByName(det(brute, "Brute force + success", "T1110.001", "High",
                     F.concat_ws(" <- ", "UserPrincipalName", "IPAddress"), F.col("first_seen"), F.col("failed_attempts")))
    .unionByName(det(travel, "Impossible travel", "T1078.004", "Medium",
                     F.concat_ws(": ", "UserPrincipalName", F.concat_ws("->", "from_country", "to_country")), F.col("TimeGenerated"), F.lit(1)))
    .unionByName(det(azure_hits, "Privileged Azure ops after compromise", "T1098.003", "Critical",
                     F.col("UserPrincipalName"), F.col("first_op"), F.col("privileged_ops"))))

detections.write.mode("overwrite").format("delta").saveAsTable("soc_detections")
summary = spark.table("soc_detections")
display(summary.orderBy(F.expr("CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 ELSE 2 END"), "first_seen"))

hourly = (failed.groupBy(F.window("TimeGenerated", "1 hour").alias("w")).count()
          .select(F.col("w.start").alias("hour"), F.col("count").alias("failed_signins"))
          .orderBy("hour").toPandas())
by_sev = summary.groupBy("severity").count().toPandas()
colors = {"Critical": "#a4262c", "High": "#d13438", "Medium": "#f7630c"}

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 4))
ax1.plot(hourly["hour"], hourly["failed_signins"], color="crimson")
ax1.set_title("Failed sign-ins per hour (the spikes are the attacks)")
ax1.tick_params(axis="x", rotation=30)
ax2.bar(by_sev["severity"], by_sev["count"], color=[colors[s] for s in by_sev["severity"]])
ax2.set_title("Detections by severity")
plt.tight_layout()
plt.show()
