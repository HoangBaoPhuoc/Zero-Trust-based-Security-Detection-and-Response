# HTTP object definition repair — historical development only

Restored opaque public IDs to HTTP A; original B and fixed params/splits unchanged. No fresh confirmation read.

same-user

| Recipe | PR-AUC | Recall | FPR | CI vs base A |
|---|---:|---:|---:|---|
| A | 0.8455 | 0.6452 | 0.0000% |  |
| A+B_proposal | 0.8848 | 0.7742 | 0.2379% | [0.0, 0.1045] |
| A_object_history | 1.0000 | 1.0000 | 0.0793% | [0.0, 0.3875] |
| A_object_history+B_core | 1.0000 | 1.0000 | 0.0000% | [0.0, 0.3875] |

CI B beyond object-history HTTP control: [-0.0, 0.0]

user

| Recipe | PR-AUC | Recall | FPR | CI vs base A |
|---|---:|---:|---:|---|
| A | 0.8243 | 0.8065 | 0.2801% |  |
| A+B_proposal | 0.8420 | 0.8065 | 0.2801% | [0.0, 0.0457] |
| A_object_history | 1.0000 | 1.0000 | 0.2381% | [0.0, 0.4597] |
| A_object_history+B_core | 1.0000 | 1.0000 | 0.1820% | [0.0, 0.4597] |

CI B beyond object-history HTTP control: [-0.0, 0.0]

Any apparent gain here is exploratory, not a guarantee or independent acceptance result.
The old dataset still lacks legitimate location reads for the attacker pool.