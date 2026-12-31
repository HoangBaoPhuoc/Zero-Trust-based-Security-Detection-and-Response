# H5 supplementary campaign — final test

Primary ML (chosen on val): XGBoost base

## Windows per class x partition

```
part                  excluded  history  test  train   val
cls                                                       
HB:H1                        0       67   285    308   127
HB:H2                        0      145    22    135     6
HB:H3                        0      165   809   1729   262
HB:H4                        0       52   250    269   137
HB:H5                        0      170   410    500   175
attack:burst                 0        0     0     88    22
attack:interleave            0        0    52      0     0
attack:scan                  0        0    39      0     0
attack:slow                  0        0    60      0     0
bg:n1_hard_benign            0     2326  4230   5919  2152
bg:n3_benign_anomaly         0     1429  2501   3466  1270
bg:unknown                   0        3     3      3     7
context                     85        0     0      0     0
```

## Attack units per partition

```
part                test  train  val
group                               
holdout:interleave     7      0    0
holdout:scan           6      0    0
holdout:slow           7      0    0
train:burst            0     16    4
```

## All test windows

```
                               detector      hp pct  unit_recall  units  false_alerts_per_day  recall   FPR  recall|attack_seen_obj  recall|attack_unseen_obj  latency_min_median  threshold  FPR|HB:H1  FPR|HB:H2  FPR|HB:H3  FPR|HB:H4  FPR|HB:H5      PR_AUC_CI unit_recall_CI         FPR_CI
                  single A_frac_obj_new          99         0.75     20                27.446   0.490 0.008                   0.470                     0.647               0.742      0.500      0.000      0.000      0.000      0.000      0.168 [0.216, 0.434] [0.550, 0.900] [0.004, 0.013]
                  single A_frac_obj_new         999         0.00     20                 0.000   0.000 0.000                   0.000                     0.000                 NaN      1.000      0.000      0.000      0.000      0.000      0.000 [0.216, 0.434] [0.000, 0.000] [0.000, 0.000]
         rule new_obj AND popularity>=1           -         0.80     20                 0.000   0.583 0.000                   0.657                     0.000               0.052      0.500      0.000      0.000      0.000      0.000      0.000            NaN            NaN            NaN
        rule foreign (verdicts present)           -         1.00     20                 0.000   1.000 0.000                   1.000                     1.000               0.398      0.500      0.000      0.000      0.000      0.000      0.000            NaN            NaN            NaN
rule foreign|unknown (verdicts present)           -         1.00     20               241.525   1.000 0.098                   1.000                     1.000               0.398      0.500      0.846      0.909      0.426      0.888      0.000            NaN            NaN            NaN
              rule foreign (all masked)           -         0.00     20                 0.000   0.000 0.000                   0.000                     0.000                 NaN      0.500      0.000      0.000      0.000      0.000      0.000            NaN            NaN            NaN
      rule foreign|unknown (all masked)           -         1.00     20              1090.521   1.000 1.000                   1.000                     1.000               0.398      0.500      1.000      1.000      1.000      1.000      1.000            NaN            NaN            NaN
                           XGBoost base depth=2  99         1.00     20               146.379   0.960 0.029                   0.985                     0.765               0.398      0.001      0.000      0.045      0.006      0.016      0.461 [0.865, 0.940] [1.000, 1.000] [0.022, 0.036]
                           XGBoost base depth=2 999         1.00     20                18.297   0.808 0.002                   0.836                     0.588               0.743      0.050      0.000      0.000      0.000      0.004      0.010 [0.865, 0.940] [1.000, 1.000] [0.001, 0.003]
                      RandomForest base  leaf=5  99         1.00     20               118.933   0.987 0.017                   1.000                     0.882               0.398      0.057      0.018      0.000      0.002      0.072      0.105 [0.797, 0.945] [1.000, 1.000] [0.012, 0.022]
                      RandomForest base  leaf=5 999         0.85     20                12.808   0.503 0.001                   0.522                     0.353               0.054      0.644      0.000      0.000      0.000      0.000      0.000 [0.797, 0.945] [0.700, 1.000] [0.000, 0.003]
                       XGBoost base+pop depth=2  99         1.00     20               126.252   0.960 0.022                   0.970                     0.882               0.398      0.000      0.007      0.000      0.021      0.068      0.268 [0.871, 0.942] [1.000, 1.000] [0.016, 0.030]
                       XGBoost base+pop depth=2 999         1.00     20                 9.149   0.695 0.001                   0.739                     0.353               0.398      0.114      0.000      0.000      0.000      0.000      0.000 [0.871, 0.942] [1.000, 1.000] [0.000, 0.001]
                  RandomForest base+pop  leaf=5  99         1.00     20               109.784   0.987 0.016                   1.000                     0.882               0.398      0.065      0.035      0.000      0.009      0.072      0.076 [0.826, 0.953] [1.000, 1.000] [0.011, 0.022]
                  RandomForest base+pop  leaf=5 999         0.95     20                16.468   0.589 0.002                   0.604                     0.471               0.742      0.531      0.000      0.000      0.000      0.000      0.000 [0.826, 0.953] [0.850, 1.000] [0.001, 0.003]
```

## Per attack variant

```
                               detector pct            subset  unit_recall  units  recall
                  single A_frac_obj_new  99 attack:interleave        0.286      7   0.038
                  single A_frac_obj_new  99       attack:scan        1.000      6   0.949
                  single A_frac_obj_new  99       attack:slow        1.000      7   0.583
                  single A_frac_obj_new 999 attack:interleave        0.000      7   0.000
                  single A_frac_obj_new 999       attack:scan        0.000      6   0.000
                  single A_frac_obj_new 999       attack:slow        0.000      7   0.000
         rule new_obj AND popularity>=1   - attack:interleave        0.714      7   0.481
         rule new_obj AND popularity>=1   -       attack:scan        1.000      6   0.974
         rule new_obj AND popularity>=1   -       attack:slow        0.714      7   0.417
        rule foreign (verdicts present)   - attack:interleave        1.000      7   1.000
        rule foreign (verdicts present)   -       attack:scan        1.000      6   1.000
        rule foreign (verdicts present)   -       attack:slow        1.000      7   1.000
rule foreign|unknown (verdicts present)   - attack:interleave        1.000      7   1.000
rule foreign|unknown (verdicts present)   -       attack:scan        1.000      6   1.000
rule foreign|unknown (verdicts present)   -       attack:slow        1.000      7   1.000
              rule foreign (all masked)   - attack:interleave        0.000      7   0.000
              rule foreign (all masked)   -       attack:scan        0.000      6   0.000
              rule foreign (all masked)   -       attack:slow        0.000      7   0.000
      rule foreign|unknown (all masked)   - attack:interleave        1.000      7   1.000
      rule foreign|unknown (all masked)   -       attack:scan        1.000      6   1.000
      rule foreign|unknown (all masked)   -       attack:slow        1.000      7   1.000
                           XGBoost base  99 attack:interleave        1.000      7   0.962
                           XGBoost base  99       attack:scan        1.000      6   1.000
                           XGBoost base  99       attack:slow        1.000      7   0.933
                           XGBoost base 999 attack:interleave        1.000      7   0.769
                           XGBoost base 999       attack:scan        1.000      6   0.974
                           XGBoost base 999       attack:slow        1.000      7   0.733
                      RandomForest base  99 attack:interleave        1.000      7   1.000
                      RandomForest base  99       attack:scan        1.000      6   1.000
                      RandomForest base  99       attack:slow        1.000      7   0.967
                      RandomForest base 999 attack:interleave        1.000      7   0.692
                      RandomForest base 999       attack:scan        0.500      6   0.154
                      RandomForest base 999       attack:slow        1.000      7   0.567
                       XGBoost base+pop  99 attack:interleave        1.000      7   0.923
                       XGBoost base+pop  99       attack:scan        1.000      6   1.000
                       XGBoost base+pop  99       attack:slow        1.000      7   0.967
                       XGBoost base+pop 999 attack:interleave        1.000      7   0.596
                       XGBoost base+pop 999       attack:scan        1.000      6   0.974
                       XGBoost base+pop 999       attack:slow        1.000      7   0.600
                  RandomForest base+pop  99 attack:interleave        1.000      7   1.000
                  RandomForest base+pop  99       attack:scan        1.000      6   1.000
                  RandomForest base+pop  99       attack:slow        1.000      7   0.967
                  RandomForest base+pop 999 attack:interleave        1.000      7   0.808
                  RandomForest base+pop 999       attack:scan        0.833      6   0.231
                  RandomForest base+pop 999       attack:slow        1.000      7   0.633
```

## Claim check (declared rule)

```
pct           ml                        against  ml_unit_recall  other_unit_recall  ml_alerts_per_day  other_alerts_per_day  ml_beats
 99 XGBoost base          single A_frac_obj_new             1.0               0.75            146.379                27.446     False
 99 XGBoost base rule new_obj AND popularity>=1             1.0               0.80            146.379                 0.000     False
999 XGBoost base          single A_frac_obj_new             1.0               0.00             18.297                 0.000     False
999 XGBoost base rule new_obj AND popularity>=1             1.0               0.80             18.297                 0.000     False
```

ML beats BOTH simple detectors at BOTH percentiles: False
