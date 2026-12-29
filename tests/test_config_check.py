import importlib.util
from pathlib import Path
import unittest


SPEC = importlib.util.spec_from_file_location(
    "check_config", Path(__file__).resolve().parents[1] / "deploy" / "check-config.py"
)
check_config = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check_config)


class ConfigCheckTest(unittest.TestCase):
    def wrap(self, location):
        return """
            http {
                access_by_lua_file /etc/nginx/conf/waf/waf.lua;
                server {
                    location %s
                }
            }
        """ % location

    def test_return_is_reported(self):
        warnings = check_config.check_text(self.wrap("/ { return 200; }"))
        self.assertEqual(len(warnings), 1)
        self.assertIn("return", warnings[0])

    def test_rewrite_last_is_reported(self):
        warnings = check_config.check_text(self.wrap("/ { rewrite ^ /other last; }"))
        self.assertEqual(len(warnings), 1)
        self.assertIn("rewrite", warnings[0])

    def test_explicit_skip_is_allowed(self):
        warnings = check_config.check_text(
            self.wrap("/ { set $waf_skip_all 1; return 200; }")
        )
        self.assertEqual(warnings, [])

    def test_server_skip_is_inherited(self):
        text = """
            http {
                access_by_lua_file waf.lua;
                server {
                    set $waf_skip_all 1;
                    location / { return 200; }
                }
            }
        """
        self.assertEqual(check_config.check_text(text), [])

    def test_lua_return_is_ignored(self):
        warnings = check_config.check_text(self.wrap(
            "/ { content_by_lua_block { local function f() return 1 end ngx.say(f()) } }"
        ))
        self.assertEqual(warnings, [])

    def test_missing_access_entry_is_reported(self):
        self.assertIn("未找到", check_config.check_text("http { server { } }")[0])


if __name__ == "__main__":
    unittest.main()
