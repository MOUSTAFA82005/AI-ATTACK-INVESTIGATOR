# Notebooks by model

One notebook per model. Each one has the same 7 parts: (1) what the model does, its algorithm, inputs, outputs and training data;
(2) the final saved model and its parameters; (3) a chart of the model (feature importance, tree, transition matrix, ...);
(4) evaluation with a confusion matrix and precision / recall / F1 on **labelled development data** (the run7 lab runs, never used for training,
not the sealed test); (5) the final **sealed** v12 results relevant to it (from `results/final_v12/sealed/SEALED-RESULTS.md`);
(6) the model run on the presentation demo log (`DEFENCE/04_Demo_logs/demo_shop_with_body.log`, a folder next to the repo, not committed: to re-run part 6, put the log there); (7) what it shows.

| notebook | model | algorithm | code |
|---|---|---|---|
| `M1_detector.ipynb` | Detector: is this request an attack? | XGBoost binary, 33 features, threshold 0.7 | `ml/detector.py` |
| `M2_context_behaviour.ipynb` | Behaviour: brute force / enumeration / scan | XGBoost, 4 classes | `ml/context_model.py` |
| `M3_attack_type.ipynb` | Attack type | XGBoost, 12 classes | `ml/attack_type.py` |
| `M4_stage.ipynb` | Attack stage (MITRE) | XGBoost, 4 classes | `ml/stage.py` |
| `M5_next_step_markov.ipynb` | Next step | Markov chain | `ml/next_step.py` |
| `M6_action_decision_tree.ipynb` | Block / rate-limit / allow | Decision tree, depth 4 | `ml/defense.py` |
| `M7_isolation_forest.ipynb` | Unusual requests | Isolation Forest | `ml/outliers.py` |
| `M8_fix_knn.ipynb` | Fix finder | k-NN, TF-IDF cosine | `ml/knowledge_base.py`, `ml/defense.py` |
| `M9_shap_explanations.ipynb` | Why? | SHAP (XGBoost pred_contribs) | `ml/explain.py` |

`_nb_common.py` holds the shared setup, the dev-data loader (cached in `var/nb_cache/`) and the chart helpers.
Run from this folder or the repo root with the project's `.venv`. The saved outputs are in the notebooks, so they can be read without running them.
The development notebooks (training, comparisons, experiments) are still in `notebooks/01_...` to `notebooks/19_...`.
