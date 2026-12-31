# H5c confirmatory (PIPELINE CHECK ON H5, NOT A RESULT)

## MAIN (mechanic_report units, evidence expired)

```
                          detector  unit_recall  units   recall_CI95  alerts_day  window_recall   FPR  units_interleave  units_scan  units_slow
                      rule foreign         1.00     20  (0.839, 1.0)       0.000          1.000 0.000                 7           6           7
              rule foreign|unknown         1.00     20  (0.839, 1.0)     241.525          1.000 0.098                 7           6           7
          rule foreign (recovered)         1.00     20  (0.839, 1.0)       0.000          1.000 0.000                 7           6           7
  rule foreign|unknown (recovered)         1.00     20  (0.839, 1.0)       7.319          1.000 0.002                 7           6           7
           PRIMARY cascade XGBoost         1.00     20  (0.839, 1.0)       1.830          1.000 0.000                 7           6           7
                       cascade LOF         1.00     20  (0.839, 1.0)       3.659          1.000 0.000                 7           6           7
cascade XGBoost refit H5+H5c train         1.00     20  (0.839, 1.0)       1.830          1.000 0.000                 7           6           7
                     XGBoost alone         1.00     20  (0.839, 1.0)      18.297          0.808 0.002                 7           6           7
                         LOF alone         0.85     20 (0.64, 0.948)     124.422          0.417 0.034                 7           6           4
```

Conditions: {'recall_ge_090': True, 'alerts_le_20': True, 'five_times_fewer': True, 'valid': False}
ML useful when evidence is missing (declared claim): False
Validity: {'main_attack_windows_unknown_share': 0.0, 'benign_windows_unknown_share': 0.09788484136310223, 'valid': False}
MAIN rows: foreign rule unit recall 1.0; windows: 8661 (attack 151); code sha256 1f60e2fd3ee9ed4d83320ed3662b085fdbc407bc030a040be4d28c0f5d3d3e2c
