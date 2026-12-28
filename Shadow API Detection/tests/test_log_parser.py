import unittest
from scanner.modules.log_parser import parse_line


class TestLogParser(unittest.TestCase):
    def test_parse_nginx_combined_line(self):
        line = '127.0.0.1 - - [26/Jul/2026:12:22:38 +0000] "GET /api/v1/users HTTP/1.1" 200 271 "https://example.com" "Python/Requests"'
        result = parse_line(line)
        self.assertIsNotNone(result)
        self.assertEqual(result['ip'], '127.0.0.1')
        self.assertEqual(result['method'], 'GET')
        self.assertEqual(result['path'], '/api/v1/users')
        self.assertEqual(result['status'], 200)
        self.assertEqual(result['size'], 271)

    def test_parse_apache_common_line(self):
        line = '192.168.1.100 - frank [10/Oct/2026:13:55:36 -0700] "POST /auth/login HTTP/1.0" 401 142'
        result = parse_line(line)
        self.assertIsNotNone(result)
        self.assertEqual(result['ip'], '192.168.1.100')
        self.assertEqual(result['method'], 'POST')
        self.assertEqual(result['path'], '/auth/login')
        self.assertEqual(result['status'], 401)
        self.assertEqual(result['size'], 142)

    def test_parse_malformed_line(self):
        bad_line = 'Not a valid log line at all'
        result = parse_line(bad_line)
        self.assertIsNone(result)

    def test_parse_empty_line(self):
        result = parse_line('   \n')
        self.assertIsNone(result)


if __name__ == '__main__':
    unittest.main()
