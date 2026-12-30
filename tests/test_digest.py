import run_all


def test_markdown_renders_errors_without_crash():
    d = {"generated": "now", "days": 7,
         "watchlist": {"domains": ["a.dk"], "emails": [], "keywords": [], "tech_stack": ["nginx"]},
         "pocindex": {"error": "boom"}, "ransomware": {"error": "boom"}, "breaches": {"error": "boom"}}
    md = run_all.render_markdown(d)
    assert md.count("Feed error: boom") == 3
