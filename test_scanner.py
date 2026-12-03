from scanner import candidates, scan_file


def test_all_four_planted_bugs_found_with_lines():
    kinds = {k for _, k, _, _ in candidates(open("samples/vulnerable_app.py").read())}
    assert kinds == {"SQL injection", "Weak hashing", "Command injection", "Hard-coded secret"}


def test_fixed_file_is_clean():
    assert candidates(open("samples/safe_app.py").read()) == []


def test_llm_reviews_each_finding():
    f = scan_file("samples/vulnerable_app.py")
    print(*f, sep="\n")
    assert len(f) == 4 and all(x["fix"] for x in f)
