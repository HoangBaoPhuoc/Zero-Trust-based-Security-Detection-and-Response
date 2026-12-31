# H5b confirmatory

```
                    detector  unit_recall  units  alerts_day  recall  FPR  units_interleave  units_scan  units_slow
                        rule         0.85     20       0.000   0.645  0.0                 5           6           6
             PRIMARY rule+RF         0.85     20       0.000   0.645  0.0                 5           6           6
               XGBoost alone         0.05     20       2.006   0.007  0.0                 1           0           0
      reference foreign rule         1.00     20       0.000   1.000  0.0                 7           6           7
rule+RF refit with H5b train         0.95     20       0.000   0.681  0.0                 7           6           6
```

ML useful (declared): False
Validity: {'attacker_req_per_min_during': 5.366666666666667, 'before': 5.258333333333333, 'valid': True}
code sha256 946a4f57bf214745a1daef3f95d86ec6a0aeae6fc0a03f86509b5e9ab06ff23e
