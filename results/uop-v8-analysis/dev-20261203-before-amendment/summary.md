# Dev (train/val) — campaign v8 env2

Sources: c0013, c0014, c0015, c0017, c0018, c0019, c0020, c0021, c0022

## Windows per class x partition

```
part                  history  train   val
cls                                       
HB:H1                     384   1046   824
HB:H2                     381    222    56
HB:H3                    1249   2884  2747
HB:H4                     346   1046   695
attack:burst                5     69    46
attack:interleave           7      0     0
bg:n1_hard_benign        4023   7725  5492
bg:n3_benign_anomaly     2377   4459  3221
bg:unknown                  5     17     7
```

## Burst units per partition

```
part                history  train  val
group                                  
holdout:interleave        1      0    0
train:burst               1     13    9
```

## Best hyper-parameters per (set, model), val; primary = A+UOP_noPDP / XGBoost (unsupervised: IForest)

```
               set   model                                         hp  unit_recall  false_alerts_per_day  latency_min_median  unit_recall_strict  false_alerts_per_day_strict  PR_AUC   ROC  R@1%FPR  recall   FPR  FPR|HB:H1  FPR|HB:H2  FPR|HB:H3  FPR|HB:H4  FPR|ev:complete  FPR|ev:partial  FPR|ev:missing
A+UOP+owner(upper) XGBoost    {"max_depth": 3, "learning_rate": 0.05}        1.000                 0.000               0.500               1.000                        0.000   1.000 1.000    1.000   1.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000            0.00
               UOP XGBoost     {"max_depth": 5, "learning_rate": 0.1}        1.000                 9.038               0.500               1.000                        0.000   1.000 1.000    1.000   1.000 0.002      0.000      0.268      0.005      0.000            0.002           0.004            0.00
             A+UOP XGBoost     {"max_depth": 3, "learning_rate": 0.1}        1.000                51.213               0.500               1.000                        0.000   1.000 1.000    1.000   1.000 0.005      0.008      0.018      0.020      0.004            0.001           0.016            0.00
         UOP_noPDP XGBoost    {"max_depth": 5, "learning_rate": 0.05}        1.000                54.226               0.500               1.000                        5.021   1.000 1.000    1.000   1.000 0.006      0.006      0.268      0.019      0.004            0.001           0.018            0.00
               UOP   OCSVM                 {"nu": 0.05, "gamma": 0.1}        1.000               138.577               0.500               1.000                        3.013   1.000 1.000    1.000   1.000 0.021      0.041      0.125      0.000      0.134            0.016           0.035            0.00
A+UOP+owner(upper)     LOF                        {"n_neighbors": 60}        1.000                76.318               0.500               1.000                        3.013   1.000 1.000    1.000   1.000 0.009      0.015      0.018      0.011      0.010            0.008           0.010            1.00
A+UOP+owner(upper)   OCSVM             {"nu": 0.05, "gamma": "scale"}        1.000                95.397               0.500               1.000                        6.025   1.000 1.000    1.000   1.000 0.009      0.011      0.161      0.006      0.033            0.007           0.013            0.75
             A+UOP   OCSVM             {"nu": 0.01, "gamma": "scale"}        1.000               217.908               0.500               1.000                       38.159   0.999 1.000    1.000   1.000 0.022      0.032      0.214      0.013      0.068            0.018           0.030            0.50
       A+UOP_noPDP XGBoost     {"max_depth": 3, "learning_rate": 0.1}        1.000               114.477               0.500               1.000                       18.075   0.991 1.000    1.000   1.000 0.011      0.019      0.054      0.030      0.014            0.005           0.024            0.00
                 A XGBoost    {"max_depth": 3, "learning_rate": 0.05}        1.000               170.711               0.500               1.000                        4.017   0.980 0.999    0.978   0.978 0.017      0.023      0.018      0.068      0.023            0.003           0.053            0.00
               UOP IForest {"max_features": 1.0, "max_samples": 1024}        1.000                59.247               0.500               0.778                        7.029   0.706 0.997    0.978   0.978 0.009      0.008      0.625      0.002      0.029            0.006           0.016            0.00
         UOP_noPDP IForest {"max_features": 1.0, "max_samples": 1024}        1.000                32.134               0.500               0.333                       10.042   0.488 0.996    0.978   0.978 0.006      0.010      0.750      0.000      0.030            0.001           0.018            0.00
       A+UOP_noPDP IForest {"max_features": 1.0, "max_samples": 1024}        1.000                35.146               0.500               0.333                        4.017   0.476 0.997    0.957   0.870 0.006      0.008      0.500      0.002      0.027            0.002           0.014            0.25
A+UOP+owner(upper) IForest {"max_features": 1.0, "max_samples": 1024}        1.000                32.134               0.500               0.000                        2.008   0.422 0.994    0.978   0.848 0.005      0.008      0.375      0.002      0.026            0.002           0.012            0.25
             A+UOP IForest {"max_features": 1.0, "max_samples": 1024}        1.000                30.126               0.500               0.111                        4.017   0.413 0.995    0.978   0.870 0.005      0.006      0.696      0.001      0.023            0.001           0.016            0.00
                 A IForest {"max_features": 1.0, "max_samples": 1024}        0.889                19.079               0.659               0.000                        4.017   0.410 0.995    0.978   0.717 0.003      0.005      0.179      0.001      0.024            0.001           0.008            0.25
         UOP_noPDP   OCSVM             {"nu": 0.01, "gamma": "scale"}        1.000               181.757               0.581               0.889                       52.218   0.405 0.969    0.630   0.804 0.025      0.044      0.339      0.012      0.102            0.019           0.040            0.00
             A+UOP     LOF                        {"n_neighbors": 60}        1.000                76.318               0.500               0.222                        3.013   0.402 0.997    0.935   0.935 0.009      0.015      0.018      0.011      0.010            0.008           0.010            1.00
       A+UOP_noPDP   OCSVM             {"nu": 0.05, "gamma": "scale"}        0.778                94.393               0.500               0.556                        8.033   0.345 0.946    0.652   0.652 0.010      0.015      0.250      0.004      0.035            0.007           0.015            0.50
                 A   OCSVM             {"nu": 0.01, "gamma": "scale"}        0.667               131.548               0.511               0.667                       14.059   0.333 0.812    0.565   0.565 0.012      0.011      0.161      0.010      0.033            0.010           0.015            0.50
       A+UOP_noPDP     LOF                        {"n_neighbors": 60}        0.333                73.305               1.819               0.111                        3.013   0.077 0.923    0.261   0.217 0.008      0.019      0.018      0.016      0.009            0.005           0.013            1.00
                 A     LOF                        {"n_neighbors": 20}        0.556               134.561               1.258               0.000                       16.067   0.063 0.910    0.370   0.413 0.011      0.010      0.054      0.009      0.017            0.011           0.011            0.00
               UOP     LOF                        {"n_neighbors": 60}        0.000               124.519                 NaN               0.000                        2.008   0.030 0.943    0.000   0.000 0.023      0.000      0.000      0.004      0.000            0.033           0.000            0.75
         UOP_noPDP     LOF                        {"n_neighbors": 20}        0.000               278.159                 NaN               0.000                       14.059   0.011 0.831    0.000   0.000 0.051      0.006      0.000      0.030      0.001            0.066           0.015            0.75
```

## Rules and single features (val)

```
   set                      model hp  unit_recall  false_alerts_per_day  latency_min_median  unit_recall_strict  false_alerts_per_day_strict  PR_AUC   ROC  R@1%FPR  recall   FPR  FPR|HB:H1  FPR|HB:H2  FPR|HB:H3  FPR|HB:H4  FPR|ev:complete  FPR|ev:partial  FPR|ev:missing
  RULE                pdp_foreign {}        1.000                 0.000               0.500                 NaN                          NaN   1.000 1.000    1.000   1.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000             0.0
  RULE     pdp_foreign_or_unknown {}        1.000               669.791               0.500                 NaN                          NaN   0.012 0.852    0.000   1.000 0.296      0.984      0.982      0.831      0.987            0.000           1.000             1.0
single        unique_object_count {}        0.000                28.117                 NaN               0.000                        2.008   0.011 0.789    0.000   0.000 0.008      0.000      0.000      0.000      0.145            0.000           0.026             0.0
single             resp_bytes_sum {}        0.000                39.163                 NaN               0.000                        5.021   0.012 0.839    0.000   0.000 0.010      0.000      0.000      0.000      0.184            0.000           0.033             0.0
single new_user_object_pair_count {}        0.000                 0.000                 NaN               0.000                        0.000   0.326 0.986    0.978   0.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000             0.0
single               uniq_obj_30m {}        0.000                12.050                 NaN               0.000                        4.017   0.003 0.374    0.000   0.000 0.007      0.021      0.071      0.002      0.042            0.004           0.014             0.0
single           uniq_vs_own_base {}        0.000                28.117                 NaN               0.000                        2.008   0.011 0.789    0.000   0.000 0.008      0.000      0.000      0.000      0.145            0.000           0.026             0.0
single             max_popularity {}        0.222                 3.013               0.231               0.222                        3.013   0.008 0.704    0.000   0.217 0.052      0.063      0.000      0.022      0.076            0.057           0.040             0.0
single              obj_req_ratio {}        0.000                 0.000                 NaN               0.000                        0.000   0.003 0.251    0.000   0.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000             0.0
single            pdp_foreign_any {}        1.000                 0.000               0.500               1.000                        0.000   1.000 1.000    1.000   1.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000             0.0
single             pdp_deny_count {}        0.000                 0.000                 NaN               0.000                        0.000   0.004 0.500    0.000   0.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000             0.0
single          pdp_unknown_count {}        0.000                62.259                 NaN               0.000                       17.071   0.004 0.352    0.000   0.000 0.019      0.016      0.000      0.000      0.337            0.000           0.064             0.0
single                    A_n_req {}        0.000                36.151                 NaN               0.000                        4.017   0.013 0.756    0.000   0.000 0.008      0.000      0.000      0.000      0.144            0.000           0.026             0.0
single                  A_pct_4xx {}        0.000                 0.000                 NaN               0.000                        0.000   0.004 0.500    0.000   0.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000             0.0
single                  A_pct_5xx {}        0.000                 0.000                 NaN               0.000                        0.000   0.004 0.500    0.000   0.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000             0.0
single                   A_n_path {}        0.000                15.063                 NaN               0.000                        1.004   0.003 0.397    0.000   0.000 0.003      0.000      0.625      0.001      0.000            0.000           0.010             0.0
single             A_path_entropy {}        0.000                54.226                 NaN               0.000                        3.013   0.003 0.369    0.000   0.000 0.006      0.008      0.607      0.013      0.004            0.001           0.019             0.0
single                 A_rw_ratio {}        0.111               107.448               1.747               0.000                        8.033   0.008 0.715    0.065   0.022 0.009      0.034      0.000      0.000      0.121            0.000           0.029             0.0
single                 A_gap_mean {}        0.000               116.485                 NaN               0.000                        5.021   0.002 0.212    0.000   0.000 0.009      0.000      0.000      0.000      0.000            0.013           0.000             0.0
single                   A_gap_cv {}        0.222                86.360               1.969               0.000                       13.054   0.008 0.768    0.043   0.043 0.011      0.024      0.054      0.011      0.115            0.002           0.033             0.0
single                A_bytes_sum {}        0.000                62.259                 NaN               0.000                       10.042   0.004 0.564    0.000   0.000 0.009      0.002      0.000      0.001      0.141            0.001           0.026             0.0
single                A_bytes_max {}        0.000                 0.000                 NaN               0.000                        0.000   0.004 0.550    0.000   0.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000             0.0
single                   A_rt_p95 {}        0.111                42.176               0.819               0.000                        0.000   0.012 0.560    0.109   0.109 0.010      0.025      0.054      0.036      0.000            0.002           0.028             0.0
single                    A_n_obj {}        0.000                28.117                 NaN               0.000                        2.008   0.011 0.786    0.000   0.000 0.008      0.000      0.000      0.000      0.145            0.000           0.026             0.0
single                A_n_obj_new {}        0.000                 0.000                 NaN               0.000                        0.000   0.326 0.986    0.978   0.000 0.000      0.000      0.000      0.000      0.000            0.000           0.000             0.0
single             A_frac_obj_new {}        1.000                 1.004               0.500               0.000                        0.000   0.881 0.989    0.978   0.978 0.000      0.000      0.000      0.002      0.000            0.001           0.000             0.0
```

## Paired bootstrap ΔPR-AUC (val; code check only, val has few attacks)

```
  model                             compare  delta_PR_AUC  CI_low  CI_high  excludes_0
XGBoost                     A+UOP_noPDP - A         0.011  -0.000    0.033       False
XGBoost                           A+UOP - A         0.020  -0.000    0.058       False
XGBoost            A+UOP - RULE|pdp_foreign         0.000   0.000    0.000       False
XGBoost A+UOP - RULE|pdp_foreign_or_unknown         0.988   0.987    0.989        True
IForest                     A+UOP_noPDP - A         0.066  -0.020    0.210       False
IForest                           A+UOP - A         0.003  -0.090    0.095       False
IForest            A+UOP - RULE|pdp_foreign        -0.587  -0.711   -0.342        True
IForest A+UOP - RULE|pdp_foreign_or_unknown         0.401   0.277    0.646        True
```

## Evidence thinning (val; code check only)

```
        set                  model  p_masked  unit_recall_mean  unit_recall_std  false_alerts_per_day_mean  false_alerts_per_day_std  PR_AUC_mean  PR_AUC_std  recall_mean  recall_std  FPR_mean  FPR_std
          A                IForest      0.00             0.889              NaN                     19.079                       NaN        0.410         NaN        0.717         NaN     0.003      NaN
          A                IForest      0.25             0.889              NaN                     19.079                       NaN        0.410         NaN        0.717         NaN     0.003      NaN
          A                IForest      0.50             0.889              NaN                     19.079                       NaN        0.410         NaN        0.717         NaN     0.003      NaN
          A                IForest      0.75             0.889              NaN                     19.079                       NaN        0.410         NaN        0.717         NaN     0.003      NaN
          A                IForest      0.90             0.889              NaN                     19.079                       NaN        0.410         NaN        0.717         NaN     0.003      NaN
          A                IForest      1.00             0.889              NaN                     19.079                       NaN        0.410         NaN        0.717         NaN     0.003      NaN
          A                XGBoost      0.00             1.000              NaN                    170.711                       NaN        0.980         NaN        0.978         NaN     0.017      NaN
          A                XGBoost      0.25             1.000              NaN                    170.711                       NaN        0.980         NaN        0.978         NaN     0.017      NaN
          A                XGBoost      0.50             1.000              NaN                    170.711                       NaN        0.980         NaN        0.978         NaN     0.017      NaN
          A                XGBoost      0.75             1.000              NaN                    170.711                       NaN        0.980         NaN        0.978         NaN     0.017      NaN
          A                XGBoost      0.90             1.000              NaN                    170.711                       NaN        0.980         NaN        0.978         NaN     0.017      NaN
          A                XGBoost      1.00             1.000              NaN                    170.711                       NaN        0.980         NaN        0.978         NaN     0.017      NaN
      A+UOP                IForest      0.00             1.000              NaN                     30.126                       NaN        0.413         NaN        0.870         NaN     0.005      NaN
      A+UOP                IForest      0.25             1.000            0.000                     30.126                     0.000        0.443       0.022        0.887       0.024     0.005    0.000
      A+UOP                IForest      0.50             1.000            0.000                     30.126                     0.000        0.474       0.022        0.878       0.025     0.005    0.000
      A+UOP                IForest      0.75             1.000            0.000                     30.126                     0.000        0.482       0.016        0.887       0.028     0.005    0.000
      A+UOP                IForest      0.90             1.000            0.000                     30.126                     0.000        0.506       0.005        0.891       0.015     0.005    0.000
      A+UOP                IForest      1.00             1.000              NaN                     30.126                       NaN        0.509         NaN        0.891         NaN     0.005      NaN
      A+UOP                XGBoost      0.00             1.000              NaN                     51.213                       NaN        1.000         NaN        1.000         NaN     0.005      NaN
      A+UOP                XGBoost      0.25             1.000            0.000                    135.967                   101.910        0.996       0.009        0.996       0.010     0.017    0.012
      A+UOP                XGBoost      0.50             1.000            0.000                    173.322                    55.728        0.996       0.004        1.000       0.000     0.020    0.007
      A+UOP                XGBoost      0.75             1.000            0.000                    199.632                    22.947        0.991       0.007        0.996       0.010     0.023    0.003
      A+UOP                XGBoost      0.90             1.000            0.000                    203.649                    18.150        0.955       0.061        1.000       0.000     0.023    0.002
      A+UOP                XGBoost      1.00             1.000              NaN                    216.904                       NaN        0.995         NaN        1.000         NaN     0.025      NaN
A+UOP_noPDP                IForest      0.00             1.000              NaN                     35.146                       NaN        0.476         NaN        0.870         NaN     0.006      NaN
A+UOP_noPDP                IForest      0.25             1.000              NaN                     35.146                       NaN        0.476         NaN        0.870         NaN     0.006      NaN
A+UOP_noPDP                IForest      0.50             1.000              NaN                     35.146                       NaN        0.476         NaN        0.870         NaN     0.006      NaN
A+UOP_noPDP                IForest      0.75             1.000              NaN                     35.146                       NaN        0.476         NaN        0.870         NaN     0.006      NaN
A+UOP_noPDP                IForest      0.90             1.000              NaN                     35.146                       NaN        0.476         NaN        0.870         NaN     0.006      NaN
A+UOP_noPDP                IForest      1.00             1.000              NaN                     35.146                       NaN        0.476         NaN        0.870         NaN     0.006      NaN
A+UOP_noPDP                XGBoost      0.00             1.000              NaN                    114.477                       NaN        0.991         NaN        1.000         NaN     0.011      NaN
A+UOP_noPDP                XGBoost      0.25             1.000              NaN                    114.477                       NaN        0.991         NaN        1.000         NaN     0.011      NaN
A+UOP_noPDP                XGBoost      0.50             1.000              NaN                    114.477                       NaN        0.991         NaN        1.000         NaN     0.011      NaN
A+UOP_noPDP                XGBoost      0.75             1.000              NaN                    114.477                       NaN        0.991         NaN        1.000         NaN     0.011      NaN
A+UOP_noPDP                XGBoost      0.90             1.000              NaN                    114.477                       NaN        0.991         NaN        1.000         NaN     0.011      NaN
A+UOP_noPDP                XGBoost      1.00             1.000              NaN                    114.477                       NaN        0.991         NaN        1.000         NaN     0.011      NaN
       RULE            pdp_foreign      0.00             1.000              NaN                      0.000                       NaN        1.000         NaN        1.000         NaN     0.000      NaN
       RULE            pdp_foreign      0.25             0.711            0.186                      0.000                     0.000        0.714       0.183        0.713       0.183     0.000    0.000
       RULE            pdp_foreign      0.50             0.422            0.241                      0.000                     0.000        0.424       0.243        0.422       0.244     0.000    0.000
       RULE            pdp_foreign      0.75             0.333            0.176                      0.000                     0.000        0.333       0.175        0.330       0.176     0.000    0.000
       RULE            pdp_foreign      0.90             0.089            0.093                      0.000                     0.000        0.090       0.091        0.087       0.091     0.000    0.000
       RULE            pdp_foreign      1.00             0.000              NaN                      0.000                       NaN        0.004         NaN        0.000         NaN     0.000      NaN
       RULE pdp_foreign_or_unknown      0.00             1.000              NaN                    669.791                       NaN        0.012         NaN        1.000         NaN     0.296      NaN
       RULE pdp_foreign_or_unknown      0.25             1.000            0.000                    669.791                     0.000        0.012       0.000        1.000       0.000     0.296    0.000
       RULE pdp_foreign_or_unknown      0.50             1.000            0.000                    669.791                     0.000        0.012       0.000        1.000       0.000     0.296    0.000
       RULE pdp_foreign_or_unknown      0.75             1.000            0.000                    669.791                     0.000        0.012       0.000        1.000       0.000     0.296    0.000
       RULE pdp_foreign_or_unknown      0.90             1.000            0.000                    669.791                     0.000        0.012       0.000        1.000       0.000     0.296    0.000
       RULE pdp_foreign_or_unknown      1.00             1.000              NaN                    669.791                       NaN        0.012         NaN        1.000         NaN     0.296      NaN
```
