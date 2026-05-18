import re

# This regex breaks the line into: ip, time, request, status, size, referer, and user_agent
APACHE_REGEX = r'(?P<ip>[\d\.]+) \S+ \S+ \[(?P<time>.*?)\] "(?P<request>.*?)" (?P<status>\d{3}) (?P<size>\S+) "(?P<referer>.*?)" "(?P<user_agent>.*?)"'

def parse_line(line):
    """
    Converts a single Apache log line into a dictionary.
    """
    match = re.match(APACHE_REGEX, line)
    if match:
        data = match.groupdict()
        # Add a helper boolean to quickly identify errors
        data['is_error'] = data['status'].startswith(('4', '5'))
        return data
    return None

if __name__ == "__main__":
    # Testing with one of the lines you just saw in your terminal
    test_line = '172.70.83.44 - - [14/May/2026:12:23:14 +0000] "GET /favicon.ico HTTP/1.1" 404 4301 "https://drunkytheclown.com/" "Mozilla/5.0"'
    
    parsed = parse_line(test_line)
    if parsed:
        print("--- Parser Test Success ---")
        for key, value in parsed.items():
            print(f"{key.upper()}: {value}")
