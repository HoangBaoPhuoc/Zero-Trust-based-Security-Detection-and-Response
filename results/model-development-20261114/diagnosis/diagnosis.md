# Chẩn đoán lỗi của mô hình hiện tại

Dữ liệu test cũ đã được xem; các bảng này không chứng minh một cấu hình mới đạt.

| Nhóm | Cửa sổ | n_req | n_obj | n_obj_new | frac_obj_new | obj_dens | deny_rate | gap_cv | r30m_newobj_mean |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| validation_false_positive | 20 | 47.0 | 1.5 | 0.0 | 0.0 | 0.0263 | 0.0465 | 4.4643 | 0.0 |
| validation_true_negative | 1896 | 65.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 3.048 | 0.0 |
| old_test_false_positive | 41 | 74.0 | 2.0 | 0.0 | 0.0 | 0.0227 | 0.0146 | 3.1062 | 0.0 |
| old_test_true_negative | 1934 | 65.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 3.0228 | 0.0 |
| validation_unseen_missed | 90 | 70.5 | 1.0 | 0.0 | 0.0 | 0.0142 | 0.0 | 3.0379 | 0.0 |
| validation_unseen_detected | 113 | 11.0 | 2.0 | 0.0 | 0.0 | 0.1429 | 0.0 | 3.8545 | 0.0 |
| old_test_unseen_missed | 115 | 83.0 | 1.0 | 0.0 | 0.0 | 0.012 | 0.0 | 3.1796 | 0.0 |
| old_test_unseen_detected | 124 | 18.5 | 2.0 | 0.0 | 0.0 | 0.0607 | 0.0 | 3.9043 | 0.0 |
| train_burst | 293 | 69.0 | 4.0 | 0.0 | 0.0 | 0.1031 | 0.0 | 3.3095 | 0.0 |
| train_slowdrip_excluded | 1218 | 51.0 | 1.0 | 0.0 | 0.0 | 0.029 | 0.0 | 3.2494 | 0.0 |

## validation_false_positive

Nhãn: {'benign_noise': 20}; entity: {'testuser02': 8, 'testuser01': 6, 'merchant01': 6}
SHAP trung bình có dấu: {'n_obj': 1.7705999612808228, 'pct_4xx': -1.104200005531311, 'obj_dens': 0.7795000076293945, 'deny_rate': -0.5218999981880188, 'deny_count': -0.4431000053882599, 'r2h_nobj_mean': -0.34119999408721924, 'xcloud_ratio': 0.3109999895095825, 'gap_cv': 0.29330000281333923, 'r30m_deny_mean': -0.21389999985694885, 'r2h_deny_mean': -0.1687999963760376, 'posture_bad': -0.1453000009059906, 'r30m_nobj_mean': -0.11729999631643295}

## validation_true_negative

Nhãn: {'benign': 1341, 'benign_noise': 555}; entity: {'merchant01': 879, 'testuser02': 570, 'testuser01': 447}
SHAP trung bình có dấu: {'n_obj': -4.173099994659424, 'obj_dens': -3.2504000663757324, 'r30m_nobj_mean': -0.9120000004768372, 'pct_4xx': 0.6949999928474426, 'deny_rate': 0.40619999170303345, 'deny_count': 0.22280000150203705, 'r2h_nobj_mean': -0.20759999752044678, 'gap_cv': -0.18410000205039978, 'bytes_max': -0.12439999729394913, 'xcloud_ratio': -0.1103999987244606, 'bytes_sum': -0.1062999963760376, 'posture_bad': -0.10450000315904617}

## old_test_false_positive

Nhãn: {'benign_noise': 41}; entity: {'merchant01': 24, 'testuser02': 11, 'testuser01': 6}
SHAP trung bình có dấu: {'n_obj': 1.9071999788284302, 'pct_4xx': -0.8598999977111816, 'deny_count': -0.5069000124931335, 'obj_dens': 0.4074000120162964, 'bytes_max': -0.4050000011920929, 'r30m_nobj_mean': 0.27239999175071716, 'deny_rate': -0.1898999959230423, 'r2h_nobj_mean': -0.17560000717639923, 'gap_cv': -0.1542000025510788, 'r30m_deny_mean': 0.1526000052690506, 'rw_ratio': 0.09679999947547913, 'bytes_sum': -0.09390000253915787}

## old_test_true_negative

Nhãn: {'benign': 1382, 'benign_noise': 552}; entity: {'merchant01': 919, 'testuser02': 559, 'testuser01': 456}
SHAP trung bình có dấu: {'n_obj': -4.127500057220459, 'obj_dens': -3.2356998920440674, 'r30m_nobj_mean': -0.9343000054359436, 'pct_4xx': 0.7060999870300293, 'deny_rate': 0.41990000009536743, 'deny_count': 0.2303999960422516, 'bytes_max': -0.23019999265670776, 'gap_cv': -0.1867000013589859, 'r2h_nobj_mean': -0.15569999814033508, 'posture_bad': -0.13199999928474426, 'bytes_sum': -0.10689999908208847, 'xcloud_ratio': -0.10450000315904617}

## validation_unseen_missed

Nhãn: {'attack': 90}; entity: {'merchant01': 43, 'testuser02': 29, 'testuser01': 18}
SHAP trung bình có dấu: {'n_obj': -5.014500141143799, 'obj_dens': -0.7226999998092651, 'bytes_max': -0.3305000066757202, 'gap_cv': -0.3212999999523163, 'deny_rate': 0.2996000051498413, 'pct_4xx': 0.2249000072479248, 'bytes_sum': -0.18690000474452972, 'deny_count': 0.1842000037431717, 'xcloud_ratio': -0.17090000212192535, 'r30m_nobj_mean': 0.11760000139474869, 'posture_bad': -0.05119999870657921, 'rw_ratio': -0.03420000150799751}

## validation_unseen_detected

Nhãn: {'attack': 113}; entity: {'testuser02': 44, 'merchant01': 36, 'testuser01': 33}
SHAP trung bình có dấu: {'obj_dens': 1.3122999668121338, 'bytes_max': -0.5343999862670898, 'n_obj': 0.40939998626708984, 'deny_rate': 0.4025999903678894, 'deny_count': 0.30230000615119934, 'pct_4xx': 0.24310000240802765, 'bytes_sum': -0.2159000039100647, 'r30m_nobj_mean': 0.13670000433921814, 'xcloud_ratio': 0.13410000503063202, 'posture_bad': -0.12890000641345978, 'gap_cv': -0.05620000138878822, 'n_req': -0.0421999990940094}

## old_test_unseen_missed

Nhãn: {'attack': 115}; entity: {'merchant01': 48, 'testuser02': 47, 'testuser01': 20}
SHAP trung bình có dấu: {'n_obj': -4.9120001792907715, 'obj_dens': -1.1854000091552734, 'bytes_max': -0.43810001015663147, 'xcloud_ratio': -0.31529998779296875, 'deny_rate': 0.24250000715255737, 'gap_cv': -0.18559999763965607, 'pct_4xx': 0.1761000007390976, 'deny_count': 0.12729999423027039, 'bytes_sum': -0.07599999755620956, 'r30m_nobj_mean': 0.07490000128746033, 'posture_bad': -0.05640000104904175, 'edge_entropy': -0.02410000003874302}

## old_test_unseen_detected

Nhãn: {'attack': 124}; entity: {'testuser01': 53, 'testuser02': 43, 'merchant01': 28}
SHAP trung bình có dấu: {'obj_dens': 1.2325999736785889, 'bytes_max': -0.8084999918937683, 'deny_count': 0.4410000145435333, 'deny_rate': 0.4025000035762787, 'pct_4xx': 0.3003000020980835, 'bytes_sum': -0.29789999127388, 'n_obj': 0.22190000116825104, 'r30m_nobj_mean': 0.14419999718666077, 'xcloud_ratio': 0.12770000100135803, 'posture_bad': -0.08839999884366989, 'gap_mean': -0.053199999034404755, 'gap_cv': 0.04769999906420708}

## train_burst

Nhãn: {'attack': 293}; entity: {'testuser02': 102, 'merchant01': 96, 'testuser01': 95}
SHAP trung bình có dấu: {}

## train_slowdrip_excluded

Nhãn: {'attack': 1218}; entity: {'merchant01': 425, 'testuser02': 420, 'testuser01': 373}
SHAP trung bình có dấu: {}