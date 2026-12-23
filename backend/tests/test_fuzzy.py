from backend.app.core.fuzzy import ATTACK_CATEGORY_SEVERITY, evaluate_fuzzy_response


def test_fuzzy_monotonicity_and_bounds():
    low = evaluate_fuzzy_response(attack_cat="Reconnaissance", attack_count=3, asset_weight=1.0)
    med = evaluate_fuzzy_response(attack_cat="DoS", attack_count=500, asset_weight=1.0)
    crit = evaluate_fuzzy_response(attack_cat="Worms", attack_count=50000, asset_weight=2.0)

    assert 0 <= low["crisp_score"] < med["crisp_score"] < crit["crisp_score"] <= 100
    assert low["response_tier"] == 1
    assert crit["response_tier"] == 4
    assert len(crit["fired_rules"]) >= 1
    assert len(crit["defuzz_curve"]) == 51


def test_fuzzy_covers_all_unsw_categories():
    for cat in ATTACK_CATEGORY_SEVERITY:
        res = evaluate_fuzzy_response(attack_cat=cat, attack_count=100, asset_weight=1.0)
        assert 0 <= res["crisp_score"] <= 100
        assert res["playbook_steps"]
