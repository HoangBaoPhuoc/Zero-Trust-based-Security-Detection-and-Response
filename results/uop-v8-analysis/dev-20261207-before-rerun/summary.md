# Dev (train/val) — campaign v8 env2

Sources: c0013, gap-20261129T2121Z-20261129T2151Z, gap-20261129T2151Z-20261129T2221Z, gap-20261129T2221Z-20261129T2251Z, gap-20261129T2251Z-20261129T2321Z, gap-20261129T2321Z-20261129T2351Z, gap-20261129T2351Z-20261130T0002Z, c0014, gap-20261130T0605Z-20261130T0635Z, gap-20261130T0635Z-20261130T0705Z, gap-20261130T0705Z-20261130T0735Z, gap-20261130T0735Z-20261130T0805Z, gap-20261130T0805Z-20261130T0835Z, gap-20261130T0835Z-20261130T0850Z, c0015, gap-20261130T1453Z-20261130T1523Z, gap-20261130T1523Z-20261130T1553Z, gap-20261130T1553Z-20261130T1623Z, gap-20261130T1623Z-20261130T1653Z, gap-20261130T1653Z-20261130T1723Z, gap-20261130T1723Z-20261130T1753Z, gap-20261130T1753Z-20261130T1823Z, gap-20261130T1823Z-20261130T1853Z, gap-20261130T1853Z-20261130T1923Z, gap-20261130T1923Z-20261130T1953Z, gap-20261130T1953Z-20261130T2023Z, gap-20261130T2023Z-20261130T2053Z, gap-20261130T2053Z-20261130T2123Z, gap-20261130T2123Z-20261130T2153Z, gap-20261130T2153Z-20261130T2223Z, gap-20261130T2223Z-20261130T2253Z, gap-20261130T2253Z-20261130T2323Z, gap-20261130T2323Z-20261130T2353Z, gap-20261130T2353Z-20261201T0023Z, gap-20261201T0023Z-20261201T0053Z, gap-20261201T0053Z-20261201T0123Z, gap-20261201T0123Z-20261201T0153Z, gap-20261201T0153Z-20261201T0223Z, gap-20261201T0223Z-20261201T0253Z, gap-20261201T0253Z-20261201T0323Z, gap-20261201T0323Z-20261201T0327Z, c0017, gap-20261201T0930Z-20261201T1000Z, gap-20261201T1000Z-20261201T1030Z, gap-20261201T1030Z-20261201T1100Z, gap-20261201T1100Z-20261201T1130Z, gap-20261201T1130Z-20261201T1200Z, gap-20261201T1200Z-20261201T1217Z, c0018, gap-20261201T1820Z-20261201T1850Z, gap-20261201T1850Z-20261201T1920Z, gap-20261201T1920Z-20261201T1950Z, gap-20261201T1950Z-20261201T2020Z, gap-20261201T2020Z-20261201T2050Z, gap-20261201T2050Z-20261201T2110Z, c0019, gap-20261202T0313Z-20261202T0343Z, gap-20261202T0343Z-20261202T0413Z, gap-20261202T0413Z-20261202T0443Z, gap-20261202T0443Z-20261202T0513Z, gap-20261202T0513Z-20261202T0543Z, gap-20261202T0543Z-20261202T0603Z, c0020, gap-20261202T1206Z-20261202T1236Z, gap-20261202T1236Z-20261202T1306Z, gap-20261202T1306Z-20261202T1336Z, gap-20261202T1336Z-20261202T1406Z, gap-20261202T1406Z-20261202T1436Z, gap-20261202T1436Z-20261202T1453Z, c0021, gap-20261202T2056Z-20261202T2126Z, gap-20261202T2126Z-20261202T2156Z, gap-20261202T2156Z-20261202T2226Z, gap-20261202T2226Z-20261202T2256Z, gap-20261202T2256Z-20261202T2326Z, c0022

## Windows per class x partition

```
part                  history  train   val
cls                                       
HB:H1                     665   1970  1119
HB:H2                     475    453    84
HB:H3                    1969   5459  3277
HB:H4                     478   1883   963
attack:burst                5    131    51
bg:n1_hard_benign        5674  13297  7124
bg:n3_benign_anomaly     3329   7818  4212
bg:unknown                  7     28    12
```

## Burst units per partition

```
part         history  train  val
group                           
train:burst        1     25   10
```

## Best hyper-parameters per (set, model), val; primary = A+UOP_noPDP / XGBoost (unsupervised: OCSVM)

```
               set   model                                         hp  unit_recall  false_alerts_per_day  false_alert_episodes_per_day  latency_min_median  unit_recall_strict  false_alerts_per_day_strict  PR_AUC   ROC  R@1%FPR  recall   FPR  FPR|HB:H1  FPR|HB:H2  FPR|HB:H3  FPR|HB:H4  FPR|ev:complete  FPR|ev:partial  FPR|ev:missing  FPR|evr:complete  FPR|evr:partial  FPR|evr:missing
             A+UOP XGBoost    {"max_depth": 5, "learning_rate": 0.05}          1.0                67.280                        76.318               0.537                 1.0                        0.000   1.000 1.000    1.000   1.000 0.006      0.007      0.012      0.024      0.003            0.003           0.012           0.000             0.006            0.000              NaN
A+UOP+owner(upper) XGBoost    {"max_depth": 3, "learning_rate": 0.05}          1.0                 0.000                         0.000               0.537                 1.0                        0.000   1.000 1.000    1.000   1.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000           0.000             0.000            0.000              NaN
               UOP XGBoost    {"max_depth": 3, "learning_rate": 0.05}          1.0                16.067                        17.071               0.537                 1.0                        0.000   1.000 1.000    1.000   1.000 0.003      0.000      0.488      0.003      0.000            0.001           0.008           0.000             0.001            0.512              NaN
         A+UOP_rec XGBoost     {"max_depth": 3, "learning_rate": 0.1}          1.0                77.322                        87.364               0.537                 1.0                        5.021   1.000 1.000    1.000   1.000 0.006      0.004      0.036      0.027      0.001            0.000           0.019           0.000             0.006            0.038              NaN
         UOP_noPDP XGBoost     {"max_depth": 5, "learning_rate": 0.1}          1.0               109.456                       133.556               0.537                 1.0                       30.126   1.000 1.000    1.000   1.000 0.014      0.021      0.821      0.041      0.009            0.002           0.044           0.000             0.010            0.850              NaN
A+UOP+owner(upper)   OCSVM                 {"nu": 0.05, "gamma": 0.1}          1.0               152.636                       201.841               0.537                 1.0                        4.017   1.000 1.000    1.000   1.000 0.016      0.005      0.643      0.001      0.036            0.015           0.019           0.000             0.013            0.675              NaN
         A+UOP_rec   OCSVM             {"nu": 0.01, "gamma": "scale"}          1.0               260.084                       401.674               0.537                 1.0                       46.192   1.000 1.000    1.000   1.000 0.033      0.030      0.548      0.010      0.066            0.031           0.035           0.333             0.030            0.575              NaN
               UOP   OCSVM             {"nu": 0.05, "gamma": "scale"}          1.0               151.632                       296.234               0.537                 1.0                        1.004   1.000 1.000    1.000   1.000 0.034      0.035      0.738      0.007      0.113            0.028           0.046           0.000             0.030            0.775              NaN
             A+UOP   OCSVM             {"nu": 0.01, "gamma": "scale"}          1.0               276.151                       438.828               0.537                 1.0                       65.272   1.000 1.000    1.000   1.000 0.035      0.038      0.524      0.020      0.078            0.032           0.043           0.333             0.033            0.550              NaN
       A+UOP_noPDP XGBoost    {"max_depth": 3, "learning_rate": 0.05}          1.0               206.862                       282.176               0.537                 1.0                       23.096   0.991 1.000    1.000   1.000 0.021      0.053      0.095      0.069      0.047            0.003           0.064           0.000             0.020            0.088              NaN
                 A XGBoost    {"max_depth": 3, "learning_rate": 0.05}          1.0               171.715                       221.925               0.537                 1.0                       42.176   0.981 0.998    0.980   0.980 0.016      0.030      0.012      0.065      0.012            0.002           0.048           0.000             0.016            0.000              NaN
A+UOP+owner(upper)     LOF                        {"n_neighbors": 20}          1.0               142.594                       158.661               0.537                 1.0                        4.017   0.825 1.000    1.000   1.000 0.014      0.023      0.155      0.017      0.021            0.010           0.021           0.667             0.013            0.162              NaN
             A+UOP     LOF                        {"n_neighbors": 20}          1.0               142.594                       158.661               0.537                 0.2                        4.017   0.772 1.000    1.000   1.000 0.014      0.023      0.155      0.017      0.021            0.010           0.021           0.667             0.013            0.162              NaN
         A+UOP_rec     LOF                        {"n_neighbors": 20}          1.0               154.644                       173.724               0.537                 0.7                        5.021   0.770 1.000    1.000   1.000 0.015      0.035      0.167      0.014      0.029            0.012           0.022           0.667             0.014            0.175              NaN
                 A   OCSVM             {"nu": 0.05, "gamma": "scale"}          1.0                94.393                       108.452               0.623                 0.4                        2.008   0.638 0.983    0.882   0.824 0.009      0.004      0.369      0.007      0.024            0.005           0.016           0.333             0.007            0.388              NaN
       A+UOP_noPDP   OCSVM             {"nu": 0.05, "gamma": "scale"}          1.0               210.879                       306.276               0.537                 0.5                        2.008   0.596 0.992    0.863   0.922 0.026      0.017      0.738      0.009      0.047            0.024           0.031           0.333             0.022            0.775              NaN
         UOP_noPDP   OCSVM                 {"nu": 0.05, "gamma": 0.1}          1.0               190.795                       386.611               0.537                 0.9                       10.042   0.569 0.991    0.941   0.980 0.044      0.068      0.726      0.000      0.192            0.035           0.066           0.000             0.040            0.762              NaN
         UOP_noPDP IForest  {"max_features": 1.0, "max_samples": 256}          1.0                19.079                        20.084               0.537                 0.5                        9.038   0.566 0.997    0.980   0.980 0.004      0.000      0.786      0.000      0.008            0.000           0.015           0.000             0.000            0.825              NaN
               UOP IForest {"max_features": 1.0, "max_samples": 1024}          1.0                17.071                        17.071               0.537                 0.0                        0.000   0.553 0.998    0.980   0.980 0.004      0.000      0.810      0.000      0.002            0.000           0.014           0.000             0.000            0.850              NaN
                 A     LOF                        {"n_neighbors": 60}          1.0               136.569                       154.644               0.540                 0.0                        6.025   0.413 0.986    0.824   0.843 0.012      0.013      0.179      0.013      0.011            0.011           0.014           0.667             0.011            0.188              NaN
                 A IForest {"max_features": 1.0, "max_samples": 1024}          1.0                20.084                        27.113               0.661                 0.0                        1.004   0.374 0.993    0.980   0.784 0.004      0.000      0.702      0.000      0.000            0.000           0.012           0.000             0.000            0.738              NaN
       A+UOP_noPDP IForest {"max_features": 1.0, "max_samples": 1024}          1.0                24.100                        27.113               0.659                 0.0                        0.000   0.330 0.997    0.980   0.804 0.005      0.001      0.869      0.000      0.000            0.001           0.015           0.000             0.001            0.912              NaN
A+UOP+owner(upper) IForest {"max_features": 1.0, "max_samples": 1024}          1.0                24.100                        27.113               0.578                 0.0                        0.000   0.308 0.996    0.980   0.784 0.005      0.002      0.798      0.000      0.001            0.001           0.014           0.333             0.001            0.838              NaN
             A+UOP IForest {"max_features": 0.5, "max_samples": 1024}          1.0                23.096                        26.109               0.661                 0.0                        0.000   0.297 0.995    0.980   0.765 0.005      0.001      0.810      0.000      0.001            0.001           0.014           0.000             0.001            0.850              NaN
       A+UOP_noPDP     LOF                        {"n_neighbors": 20}          1.0               165.690                       189.791               0.540                 0.1                        5.021   0.271 0.989    0.725   0.843 0.016      0.038      0.190      0.016      0.030            0.013           0.025           0.667             0.015            0.200              NaN
         A+UOP_rec IForest {"max_features": 0.5, "max_samples": 1024}          0.6                19.079                        21.088               1.189                 0.0                        0.000   0.201 0.993    0.980   0.294 0.005      0.000      0.857      0.000      0.000            0.000           0.015           0.000             0.000            0.900              NaN
               UOP     LOF                        {"n_neighbors": 35}          0.0               135.565                       214.895                 NaN                 0.0                        3.013   0.015 0.891    0.000   0.000 0.030      0.008      0.000      0.037      0.003            0.033           0.023           0.000             0.030            0.000              NaN
         UOP_noPDP     LOF                        {"n_neighbors": 35}          0.0               141.590                       257.071                 NaN                 0.0                        1.004   0.007 0.762    0.000   0.000 0.037      0.003      0.000      0.076      0.001            0.035           0.042           0.000             0.037            0.000              NaN
```

## Rules and single features (val)

```
   set                      model hp  unit_recall  false_alerts_per_day  false_alert_episodes_per_day  latency_min_median  unit_recall_strict  false_alerts_per_day_strict  PR_AUC   ROC  R@1%FPR  recall   FPR  FPR|HB:H1  FPR|HB:H2  FPR|HB:H3  FPR|HB:H4  FPR|ev:complete  FPR|ev:partial  FPR|ev:missing  FPR|evr:complete  FPR|evr:partial  FPR|evr:missing
  RULE                pdp_foreign {}          1.0                 0.000                         0.000               0.537                 NaN                          NaN   1.000 1.000    1.000   1.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000           0.000             0.000            0.000              NaN
  RULE     pdp_foreign_or_unknown {}          1.0               630.628                       843.515               0.537                 NaN                          NaN   0.010 0.854    0.000   1.000 0.291      0.983      0.952      0.835      0.985            0.000           1.000           1.000             0.288            1.000              NaN
  RULE            pdp_foreign_rec {}          1.0                 0.000                         0.000               0.537                 NaN                          NaN   1.000 1.000    1.000   1.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000           0.000             0.000            0.000              NaN
  RULE pdp_foreign_or_unknown_rec {}          1.0                16.067                        16.067               0.537                 NaN                          NaN   0.389 0.998    1.000   1.000 0.005      0.000      0.952      0.000      0.000            0.000           0.016           0.000             0.000            1.000              NaN
single        unique_object_count {}          0.0                40.167                        40.167                 NaN                 0.0                       14.059   0.010 0.789    0.000   0.000 0.009      0.000      0.000      0.000      0.151            0.000           0.030           0.000             0.009            0.000              NaN
single             resp_bytes_sum {}          0.0                49.205                        50.209                 NaN                 0.0                        8.033   0.011 0.842    0.000   0.000 0.009      0.000      0.000      0.000      0.165            0.000           0.033           0.000             0.010            0.000              NaN
single new_user_object_pair_count {}          0.0                 0.000                         0.000                 NaN                 0.0                        0.000   0.377 0.988    0.980   0.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000           0.000             0.000            0.000              NaN
single               uniq_obj_30m {}          0.0                21.088                        17.071                 NaN                 0.0                        7.029   0.004 0.423    0.000   0.000 0.010      0.015      0.048      0.003      0.056            0.007           0.016           0.000             0.010            0.050              NaN
single           uniq_vs_own_base {}          0.0                40.167                        40.167                 NaN                 0.0                       14.059   0.010 0.789    0.000   0.000 0.009      0.000      0.000      0.000      0.151            0.000           0.030           0.000             0.009            0.000              NaN
single             max_popularity {}          0.4               317.322                        13.054               0.379                 0.4                      317.322   0.004 0.640    0.000   0.392 0.277      0.282      0.298      0.264      0.291            0.281           0.268           0.000             0.277            0.312              NaN
single              obj_req_ratio {}          0.0                 0.000                         0.000                 NaN                 0.0                        0.000   0.003 0.257    0.000   0.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000           0.000             0.000            0.000              NaN
single            pdp_foreign_any {}          1.0                 0.000                         0.000               0.537                 1.0                        0.000   1.000 1.000    1.000   1.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000           0.000             0.000            0.000              NaN
single             pdp_deny_count {}          0.0                 0.000                         0.000                 NaN                 0.0                        0.000   0.003 0.500    0.000   0.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000           0.000             0.000            0.000              NaN
single          pdp_unknown_count {}          0.0                88.368                        88.368                 NaN                 0.0                       23.096   0.003 0.354    0.000   0.000 0.021      0.013      0.000      0.000      0.349            0.000           0.072           0.333             0.021            0.000              NaN
single                    A_n_req {}          0.0                53.222                        56.234                 NaN                 0.0                       11.046   0.010 0.764    0.000   0.000 0.009      0.000      0.000      0.000      0.154            0.000           0.030           0.000             0.009            0.000              NaN
single                  A_pct_4xx {}          0.0                 0.000                         0.000                 NaN                 0.0                        0.000   0.003 0.500    0.000   0.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000           0.000             0.000            0.000              NaN
single                  A_pct_5xx {}          0.0                 0.000                         0.000                 NaN                 0.0                        0.000   0.003 0.500    0.000   0.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000           0.000             0.000            0.000              NaN
single                   A_n_path {}          0.0                20.084                        22.092                 NaN                 0.0                        1.004   0.003 0.412    0.000   0.000 0.003      0.000      0.500      0.001      0.003            0.001           0.010           0.000             0.001            0.525              NaN
single             A_path_entropy {}          0.0                49.205                        60.251                 NaN                 0.0                        4.017   0.002 0.397    0.000   0.000 0.006      0.005      0.488      0.011      0.004            0.001           0.017           0.000             0.003            0.512              NaN
single                 A_rw_ratio {}          0.1               122.510                       146.611               1.747                 0.0                       15.063   0.007 0.719    0.020   0.020 0.009      0.032      0.000      0.000      0.121            0.000           0.031           0.000             0.009            0.000              NaN
single                 A_gap_mean {}          0.0               134.561                       134.561                 NaN                 0.0                        3.013   0.002 0.206    0.000   0.000 0.008      0.000      0.000      0.000      0.000            0.011           0.000           0.000             0.008            0.000              NaN
single                   A_gap_cv {}          0.2                98.410                       100.418               1.969                 0.0                       15.063   0.007 0.763    0.039   0.039 0.010      0.024      0.048      0.010      0.102            0.002           0.031           0.000             0.010            0.050              NaN
single                A_bytes_sum {}          0.0                83.347                        87.364                 NaN                 0.0                       11.046   0.004 0.575    0.000   0.000 0.011      0.003      0.000      0.001      0.166            0.001           0.034           0.000             0.011            0.000              NaN
single                A_bytes_max {}          0.0                 0.000                         0.000                 NaN                 0.0                        0.000   0.003 0.505    0.000   0.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000           0.000             0.000            0.000              NaN
single                   A_rt_p95 {}          0.0                26.109                        26.109                 NaN                 0.0                        1.004   0.012 0.605    0.098   0.000 0.004      0.000      0.143      0.016      0.000            0.001           0.011           0.000             0.003            0.150              NaN
single                    A_n_obj {}          0.0                41.172                        41.172                 NaN                 0.0                       14.059   0.010 0.785    0.000   0.000 0.009      0.000      0.000      0.000      0.152            0.000           0.030           0.000             0.009            0.000              NaN
single                A_n_obj_new {}          0.0                 0.000                         0.000                 NaN                 0.0                        0.000   0.377 0.988    0.980   0.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000           0.000             0.000            0.000              NaN
single             A_frac_obj_new {}          1.0                 0.000                         0.000               0.537                 0.0                        0.000   0.980 0.990    0.980   0.980 0.000      0.000      0.000      0.000      0.000            0.000           0.000           0.000             0.000            0.000              NaN
```

## Evidence recovery: own-report reads unknown before / after log-derived ownership memory (per source)

```
{
 "c0013": {
  "n": 412,
  "unknown_raw": 0.167,
  "unknown_rec": 0.167
 },
 "c0014": {
  "n": 666,
  "unknown_raw": 0.039,
  "unknown_rec": 0.039
 },
 "c0015": {
  "n": 586,
  "unknown_raw": 0.02,
  "unknown_rec": 0.02
 },
 "c0017": {
  "n": 759,
  "unknown_raw": 0.577,
  "unknown_rec": 0.025
 },
 "c0018": {
  "n": 743,
  "unknown_raw": 0.635,
  "unknown_rec": 0.015
 },
 "c0019": {
  "n": 785,
  "unknown_raw": 0.739,
  "unknown_rec": 0.006
 },
 "c0020": {
  "n": 712,
  "unknown_raw": 0.831,
  "unknown_rec": 0.004
 },
 "c0021": {
  "n": 722,
  "unknown_raw": 0.904,
  "unknown_rec": 0.007
 },
 "c0022": {
  "n": 720,
  "unknown_raw": 0.908,
  "unknown_rec": 0.004
 },
 "gap-20261": {
  "n": 3706,
  "unknown_raw": 0.529,
  "unknown_rec": 0.02
 }
}
```

## Val windows by evidence state, raw x recovered (columns: y)

```
y                          0   1
evidence evidence_rec           
complete complete      11903  51
missing  complete          3   0
partial  complete       4805   0
         partial          80   0
```

## Rules vs cascade (rule + A+UOP_noPDP model on unknown-evidence windows), val

```
        set                      model hp  unit_recall  false_alerts_per_day  false_alert_episodes_per_day  latency_min_median  unit_recall_strict  false_alerts_per_day_strict  PR_AUC   ROC  R@1%FPR  recall   FPR  FPR|HB:H1  FPR|HB:H2  FPR|HB:H3  FPR|HB:H4  FPR|ev:complete  FPR|ev:partial  FPR|ev:missing  FPR|evr:complete  FPR|evr:partial  FPR|evr:missing  recall|ev:complete  recall|ev:partial  recall|ev:missing  recall|evr:complete  recall|evr:partial  recall|evr:missing
       RULE                pdp_foreign {}          1.0                 0.000                         0.000               0.537                 NaN                          NaN   1.000 1.000      1.0     1.0 0.000      0.000      0.000      0.000      0.000              0.0           0.000             0.0             0.000            0.000              NaN                 1.0                NaN                NaN                  1.0                 NaN                 NaN
       RULE     pdp_foreign_or_unknown {}          1.0               630.628                       843.515               0.537                 NaN                          NaN   0.010 0.854      0.0     1.0 0.291      0.983      0.952      0.835      0.985              0.0           1.000             1.0             0.288            1.000              NaN                 1.0                NaN                NaN                  1.0                 NaN                 NaN
       RULE            pdp_foreign_rec {}          1.0                 0.000                         0.000               0.537                 NaN                          NaN   1.000 1.000      1.0     1.0 0.000      0.000      0.000      0.000      0.000              0.0           0.000             0.0             0.000            0.000              NaN                 1.0                NaN                NaN                  1.0                 NaN                 NaN
       RULE pdp_foreign_or_unknown_rec {}          1.0                16.067                        16.067               0.537                 NaN                          NaN   0.389 0.998      1.0     1.0 0.005      0.000      0.952      0.000      0.000              0.0           0.016             0.0             0.000            1.000              NaN                 1.0                NaN                NaN                  1.0                 NaN                 NaN
    CASCADE                    XGBoost {}          1.0                75.314                        87.364               0.537                 1.0                        5.021   1.000 1.000      1.0     1.0 0.006      0.016      0.024      0.022      0.009              0.0           0.021             0.0             0.006            0.025              NaN                 1.0                NaN                NaN                  1.0                 NaN                 NaN
CASCADE_rec                    XGBoost {}          1.0                 0.000                         0.000               0.537                 1.0                        0.000   1.000 1.000      1.0     1.0 0.000      0.000      0.000      0.000      0.000              0.0           0.000             0.0             0.000            0.000              NaN                 1.0                NaN                NaN                  1.0                 NaN                 NaN
    CASCADE                      OCSVM {}          1.0                 5.021                         5.021               0.537                 1.0                        0.000   1.000 1.000      1.0     1.0 0.001      0.000      0.143      0.000      0.000              0.0           0.002             0.0             0.000            0.150              NaN                 1.0                NaN                NaN                  1.0                 NaN                 NaN
CASCADE_rec                      OCSVM {}          1.0                 0.000                         0.000               0.537                 1.0                        0.000   1.000 1.000      1.0     1.0 0.000      0.000      0.000      0.000      0.000              0.0           0.000             0.0             0.000            0.000              NaN                 1.0                NaN                NaN                  1.0                 NaN                 NaN
```

## Paired bootstrap ΔPR-AUC (val; code check only, val has few attacks)

```
  model                             compare  delta_PR_AUC  CI_low  CI_high  excludes_0
XGBoost                     A+UOP_noPDP - A         0.010  -0.000    0.032       False
XGBoost                           A+UOP - A         0.019  -0.000    0.055       False
XGBoost            A+UOP - RULE|pdp_foreign         0.000  -0.000    0.000       False
XGBoost A+UOP - RULE|pdp_foreign_or_unknown         0.990   0.989    0.990        True
  OCSVM                     A+UOP_noPDP - A        -0.041  -0.125    0.037       False
  OCSVM                           A+UOP - A         0.362   0.157    0.588        True
  OCSVM            A+UOP - RULE|pdp_foreign         0.000  -0.000    0.000       False
  OCSVM A+UOP - RULE|pdp_foreign_or_unknown         0.990   0.989    0.990        True
```

## Evidence thinning (val; code check only)

```
        set                      model  p_masked  unit_recall_mean  unit_recall_std  false_alerts_per_day_mean  false_alerts_per_day_std  false_alert_episodes_per_day_mean  false_alert_episodes_per_day_std  PR_AUC_mean  PR_AUC_std  recall_mean  recall_std  FPR_mean  FPR_std
          A                      OCSVM      0.00              1.00              NaN                     94.393                       NaN                            108.452                               NaN        0.638         NaN        0.824         NaN     0.009      NaN
          A                      OCSVM      0.25              1.00              NaN                     94.393                       NaN                            108.452                               NaN        0.638         NaN        0.824         NaN     0.009      NaN
          A                      OCSVM      0.50              1.00              NaN                     94.393                       NaN                            108.452                               NaN        0.638         NaN        0.824         NaN     0.009      NaN
          A                      OCSVM      0.75              1.00              NaN                     94.393                       NaN                            108.452                               NaN        0.638         NaN        0.824         NaN     0.009      NaN
          A                      OCSVM      0.90              1.00              NaN                     94.393                       NaN                            108.452                               NaN        0.638         NaN        0.824         NaN     0.009      NaN
          A                      OCSVM      1.00              1.00              NaN                     94.393                       NaN                            108.452                               NaN        0.638         NaN        0.824         NaN     0.009      NaN
          A                    XGBoost      0.00              1.00              NaN                    171.715                       NaN                            221.925                               NaN        0.981         NaN        0.980         NaN     0.016      NaN
          A                    XGBoost      0.25              1.00              NaN                    171.715                       NaN                            221.925                               NaN        0.981         NaN        0.980         NaN     0.016      NaN
          A                    XGBoost      0.50              1.00              NaN                    171.715                       NaN                            221.925                               NaN        0.981         NaN        0.980         NaN     0.016      NaN
          A                    XGBoost      0.75              1.00              NaN                    171.715                       NaN                            221.925                               NaN        0.981         NaN        0.980         NaN     0.016      NaN
          A                    XGBoost      0.90              1.00              NaN                    171.715                       NaN                            221.925                               NaN        0.981         NaN        0.980         NaN     0.016      NaN
          A                    XGBoost      1.00              1.00              NaN                    171.715                       NaN                            221.925                               NaN        0.981         NaN        0.980         NaN     0.016      NaN
      A+UOP                      OCSVM      0.00              1.00              NaN                    276.151                       NaN                            438.828                               NaN        1.000         NaN        1.000         NaN     0.035      NaN
      A+UOP                      OCSVM      0.25              1.00            0.000                    265.908                     6.935                            421.556                            15.384        0.871       0.090        0.918       0.064     0.034    0.002
      A+UOP                      OCSVM      0.50              0.96            0.055                    267.113                     4.868                            421.155                             7.926        0.752       0.110        0.831       0.092     0.034    0.001
      A+UOP                      OCSVM      0.75              1.00            0.000                    269.121                    13.246                            418.946                            20.276        0.710       0.123        0.816       0.096     0.034    0.002
      A+UOP                      OCSVM      0.90              1.00            0.000                    268.117                     8.954                            412.720                             9.941        0.553       0.059        0.714       0.038     0.034    0.001
      A+UOP                      OCSVM      1.00              1.00              NaN                    270.126                       NaN                            412.720                               NaN        0.504         NaN        0.686         NaN     0.034      NaN
      A+UOP                    XGBoost      0.00              1.00              NaN                     67.280                       NaN                             76.318                               NaN        1.000         NaN        1.000         NaN     0.006      NaN
      A+UOP                    XGBoost      0.25              1.00            0.000                     91.582                    52.302                            107.448                            59.607        0.996       0.009        0.996       0.009     0.012    0.006
      A+UOP                    XGBoost      0.50              1.00            0.000                    157.456                    62.982                            221.121                           115.637        0.994       0.009        0.996       0.009     0.019    0.009
      A+UOP                    XGBoost      0.75              1.00            0.000                    177.741                    49.159                            238.594                            77.578        0.992       0.006        0.996       0.009     0.020    0.006
      A+UOP                    XGBoost      0.90              1.00            0.000                    182.561                    40.824                            246.628                            51.993        0.988       0.004        0.996       0.009     0.019    0.004
      A+UOP                    XGBoost      1.00              1.00              NaN                    219.916                       NaN                            292.218                               NaN        0.987         NaN        1.000         NaN     0.022      NaN
A+UOP_noPDP                      OCSVM      0.00              1.00              NaN                    210.879                       NaN                            306.276                               NaN        0.596         NaN        0.922         NaN     0.026      NaN
A+UOP_noPDP                      OCSVM      0.25              1.00              NaN                    210.879                       NaN                            306.276                               NaN        0.596         NaN        0.922         NaN     0.026      NaN
A+UOP_noPDP                      OCSVM      0.50              1.00              NaN                    210.879                       NaN                            306.276                               NaN        0.596         NaN        0.922         NaN     0.026      NaN
A+UOP_noPDP                      OCSVM      0.75              1.00              NaN                    210.879                       NaN                            306.276                               NaN        0.596         NaN        0.922         NaN     0.026      NaN
A+UOP_noPDP                      OCSVM      0.90              1.00              NaN                    210.879                       NaN                            306.276                               NaN        0.596         NaN        0.922         NaN     0.026      NaN
A+UOP_noPDP                      OCSVM      1.00              1.00              NaN                    210.879                       NaN                            306.276                               NaN        0.596         NaN        0.922         NaN     0.026      NaN
A+UOP_noPDP                    XGBoost      0.00              1.00              NaN                    206.862                       NaN                            282.176                               NaN        0.991         NaN        1.000         NaN     0.021      NaN
A+UOP_noPDP                    XGBoost      0.25              1.00              NaN                    206.862                       NaN                            282.176                               NaN        0.991         NaN        1.000         NaN     0.021      NaN
A+UOP_noPDP                    XGBoost      0.50              1.00              NaN                    206.862                       NaN                            282.176                               NaN        0.991         NaN        1.000         NaN     0.021      NaN
A+UOP_noPDP                    XGBoost      0.75              1.00              NaN                    206.862                       NaN                            282.176                               NaN        0.991         NaN        1.000         NaN     0.021      NaN
A+UOP_noPDP                    XGBoost      0.90              1.00              NaN                    206.862                       NaN                            282.176                               NaN        0.991         NaN        1.000         NaN     0.021      NaN
A+UOP_noPDP                    XGBoost      1.00              1.00              NaN                    206.862                       NaN                            282.176                               NaN        0.991         NaN        1.000         NaN     0.021      NaN
  A+UOP_rec                      OCSVM      0.00              1.00              NaN                    260.084                       NaN                            401.674                               NaN        1.000         NaN        1.000         NaN     0.033      NaN
  A+UOP_rec                      OCSVM      0.25              1.00            0.000                    262.494                     5.436                            410.310                            13.798        0.871       0.092        0.922       0.060     0.034    0.002
  A+UOP_rec                      OCSVM      0.50              0.96            0.055                    265.305                     8.262                            410.711                            20.629        0.756       0.110        0.831       0.092     0.034    0.002
  A+UOP_rec                      OCSVM      0.75              1.00            0.000                    268.720                     7.468                            410.912                            13.235        0.718       0.120        0.820       0.089     0.034    0.001
  A+UOP_rec                      OCSVM      0.90              1.00            0.000                    267.113                     3.095                            405.891                             2.500        0.571       0.057        0.714       0.038     0.033    0.000
  A+UOP_rec                      OCSVM      1.00              1.00              NaN                    269.121                       NaN                            407.699                               NaN        0.522         NaN        0.686         NaN     0.033      NaN
  A+UOP_rec                    XGBoost      0.00              1.00              NaN                     77.322                       NaN                             87.364                               NaN        1.000         NaN        1.000         NaN     0.006      NaN
  A+UOP_rec                    XGBoost      0.25              1.00            0.000                     78.728                    52.394                             97.808                            63.711        0.996       0.008        0.996       0.009     0.010    0.004
  A+UOP_rec                    XGBoost      0.50              1.00            0.000                    137.573                    68.502                            208.669                           123.795        0.996       0.008        0.996       0.009     0.018    0.010
  A+UOP_rec                    XGBoost      0.75              1.00            0.000                    167.297                    57.065                            243.615                            91.324        0.994       0.006        1.000       0.000     0.018    0.006
  A+UOP_rec                    XGBoost      0.90              1.00            0.000                    210.276                    49.034                            312.301                            87.370        0.989       0.005        0.996       0.009     0.023    0.006
  A+UOP_rec                    XGBoost      1.00              1.00              NaN                    221.925                       NaN                            319.331                               NaN        0.988         NaN        1.000         NaN     0.023      NaN
    CASCADE                      OCSVM      0.00              1.00              NaN                      5.021                       NaN                              5.021                               NaN        1.000         NaN        1.000         NaN     0.001      NaN
    CASCADE                      OCSVM      0.25              0.96            0.055                     10.845                     6.000                             11.247                             6.083        0.916       0.062        0.894       0.074     0.001    0.001
    CASCADE                      OCSVM      0.50              1.00            0.000                     30.728                    17.560                             33.339                            20.114        0.829       0.086        0.859       0.054     0.004    0.002
    CASCADE                      OCSVM      0.75              1.00            0.000                     54.226                    25.335                             63.665                            32.428        0.788       0.100        0.910       0.036     0.006    0.003
    CASCADE                      OCSVM      0.90              1.00            0.000                     91.983                    27.295                            114.879                            39.424        0.651       0.049        0.886       0.051     0.010    0.003
    CASCADE                      OCSVM      1.00              1.00              NaN                    109.456                       NaN                            140.586                               NaN        0.605         NaN        0.902         NaN     0.012      NaN
    CASCADE                    XGBoost      0.00              1.00              NaN                     75.314                       NaN                             87.364                               NaN        1.000         NaN        1.000         NaN     0.006      NaN
    CASCADE                    XGBoost      0.25              1.00            0.000                     99.013                    15.712                            114.879                            19.518        0.998       0.004        1.000       0.000     0.008    0.001
    CASCADE                    XGBoost      0.50              1.00            0.000                    116.285                    12.429                            139.180                            19.114        0.997       0.005        1.000       0.000     0.010    0.001
    CASCADE                    XGBoost      0.75              1.00            0.000                    126.728                     7.255                            156.854                            13.666        0.993       0.004        1.000       0.000     0.011    0.001
    CASCADE                    XGBoost      0.90              1.00            0.000                    138.778                     6.935                            176.937                            12.286        0.991       0.000        1.000       0.000     0.012    0.001
    CASCADE                    XGBoost      1.00              1.00              NaN                    143.598                       NaN                            185.774                               NaN        0.991         NaN        1.000         NaN     0.013      NaN
CASCADE_rec                      OCSVM      0.00              1.00              NaN                      0.000                       NaN                              0.000                               NaN        1.000         NaN        1.000         NaN     0.000      NaN
CASCADE_rec                      OCSVM      0.25              0.86            0.089                      2.209                     1.796                              2.209                             1.796        0.922       0.060        0.820       0.086     0.000    0.000
CASCADE_rec                      OCSVM      0.50              0.88            0.084                     10.644                     9.726                             11.046                            10.216        0.835       0.085        0.773       0.066     0.001    0.001
CASCADE_rec                      OCSVM      0.75              0.98            0.045                     24.904                    17.268                             26.912                            19.334        0.791       0.100        0.808       0.089     0.003    0.002
CASCADE_rec                      OCSVM      0.90              1.00            0.000                     62.661                    25.430                             74.711                            33.738        0.654       0.050        0.847       0.071     0.007    0.003
CASCADE_rec                      OCSVM      1.00              1.00              NaN                     80.335                       NaN                             98.410                               NaN        0.606         NaN        0.882         NaN     0.009      NaN
CASCADE_rec                    XGBoost      0.00              1.00              NaN                      0.000                       NaN                              0.000                               NaN        1.000         NaN        1.000         NaN     0.000      NaN
CASCADE_rec                    XGBoost      0.25              1.00            0.000                     14.661                    12.146                             16.669                            14.905        0.999       0.002        1.000       0.000     0.001    0.001
CASCADE_rec                    XGBoost      0.50              1.00            0.000                     35.749                    19.531                             45.389                            26.506        0.998       0.003        1.000       0.000     0.003    0.002
CASCADE_rec                    XGBoost      0.75              1.00            0.000                     55.029                    17.871                             71.699                            25.853        0.995       0.003        1.000       0.000     0.005    0.002
CASCADE_rec                    XGBoost      0.90              1.00            0.000                     84.151                    14.765                            111.063                            22.224        0.992       0.001        1.000       0.000     0.008    0.001
CASCADE_rec                    XGBoost      1.00              1.00              NaN                     94.393                       NaN                            126.527                               NaN        0.992         NaN        1.000         NaN     0.009      NaN
       RULE                pdp_foreign      0.00              1.00              NaN                      0.000                       NaN                              0.000                               NaN        1.000         NaN        1.000         NaN     0.000      NaN
       RULE                pdp_foreign      0.25              0.76            0.134                      0.000                     0.000                              0.000                             0.000        0.762       0.137        0.761       0.138     0.000    0.000
       RULE                pdp_foreign      0.50              0.50            0.212                      0.000                     0.000                              0.000                             0.000        0.503       0.210        0.502       0.211     0.000    0.000
       RULE                pdp_foreign      0.75              0.38            0.192                      0.000                     0.000                              0.000                             0.000        0.378       0.194        0.376       0.194     0.000    0.000
       RULE                pdp_foreign      0.90              0.08            0.084                      0.000                     0.000                              0.000                             0.000        0.081       0.082        0.078       0.082     0.000    0.000
       RULE                pdp_foreign      1.00              0.00              NaN                      0.000                       NaN                              0.000                               NaN        0.003         NaN        0.000         NaN     0.000      NaN
       RULE     pdp_foreign_or_unknown      0.00              1.00              NaN                    630.628                       NaN                            843.515                               NaN        0.010         NaN        1.000         NaN     0.291      NaN
       RULE     pdp_foreign_or_unknown      0.25              1.00            0.000                    676.218                    32.068                            786.075                            40.351        0.009       0.001        1.000       0.000     0.353    0.044
       RULE     pdp_foreign_or_unknown      0.50              1.00            0.000                    738.678                    50.518                            701.121                            69.960        0.007       0.001        1.000       0.000     0.438    0.069
       RULE     pdp_foreign_or_unknown      0.75              1.00            0.000                    791.096                    50.327                            628.418                            67.667        0.006       0.001        1.000       0.000     0.511    0.070
       RULE     pdp_foreign_or_unknown      0.90              1.00            0.000                    870.828                    37.509                            517.155                            58.247        0.005       0.000        1.000       0.000     0.621    0.053
       RULE     pdp_foreign_or_unknown      1.00              1.00              NaN                    895.732                       NaN                            476.987                               NaN        0.005         NaN        1.000         NaN     0.656      NaN
       RULE pdp_foreign_or_unknown_rec      0.00              1.00              NaN                     16.067                       NaN                             16.067                               NaN        0.389         NaN        1.000         NaN     0.005      NaN
       RULE pdp_foreign_or_unknown_rec      0.25              1.00            0.000                    109.456                    66.051                             17.674                             1.824        0.102       0.161        1.000       0.000     0.087    0.058
       RULE pdp_foreign_or_unknown_rec      0.50              1.00            0.000                    240.803                   106.891                             20.485                             2.713        0.018       0.009        1.000       0.000     0.204    0.094
       RULE pdp_foreign_or_unknown_rec      0.75              1.00            0.000                    352.469                   105.697                             21.891                             1.932        0.011       0.004        1.000       0.000     0.303    0.094
       RULE pdp_foreign_or_unknown_rec      0.90              1.00            0.000                    520.770                    83.025                             24.703                             0.898        0.007       0.001        1.000       0.000     0.452    0.074
       RULE pdp_foreign_or_unknown_rec      1.00              1.00              NaN                    576.402                       NaN                             25.105                               NaN        0.006         NaN        1.000         NaN     0.502      NaN
       RULE            pdp_foreign_rec      0.00              1.00              NaN                      0.000                       NaN                              0.000                               NaN        1.000         NaN        1.000         NaN     0.000      NaN
       RULE            pdp_foreign_rec      0.25              0.76            0.134                      0.000                     0.000                              0.000                             0.000        0.762       0.137        0.761       0.138     0.000    0.000
       RULE            pdp_foreign_rec      0.50              0.50            0.212                      0.000                     0.000                              0.000                             0.000        0.503       0.210        0.502       0.211     0.000    0.000
       RULE            pdp_foreign_rec      0.75              0.38            0.192                      0.000                     0.000                              0.000                             0.000        0.378       0.194        0.376       0.194     0.000    0.000
       RULE            pdp_foreign_rec      0.90              0.08            0.084                      0.000                     0.000                              0.000                             0.000        0.081       0.082        0.078       0.082     0.000    0.000
       RULE            pdp_foreign_rec      1.00              0.00              NaN                      0.000                       NaN                              0.000                               NaN        0.003         NaN        0.000         NaN     0.000      NaN
```
