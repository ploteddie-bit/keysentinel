"""Out-of-band replay. Nothing in this process can change a relay decision."""

import argparse
from http.client import HTTPConnection
import json
import sys
from time import perf_counter


CASES = [
    ('normal poll', False, [(0, True), (1000, True)]),
    ('typo on retry', False, [(0, False), (500, True)]),
    ('denied operation', True, [(0, True), (250, False)]),
    ('unauthorized burst', True, [(0, True), (20, True), (50, True)]),
    ('legitimate burst', False, [(0, True), (20, True), (50, True)]),
    ('single misuse', True, [(0, True)]),
]


def project(events):
    result = []
    for event in events:
        stamp, allowed = event['ms'], event['allowed']
        if type(stamp) is not int or stamp < 0 or (result and stamp < result[-1]['ms']):
            raise ValueError('Invalid event time')
        if type(allowed) is not bool:
            raise ValueError('Invalid policy verdict')
        result.append({'ms': stamp, 'allowed': allowed})
    return result


def control(events):
    return len(events) >= 3 and events[-1]['ms'] - events[-3]['ms'] <= 100


def ollama(model, events):
    payload = {'model': model, 'stream': False, 'format': 'json', 'options': {'temperature': 0},
               'messages': [{'role': 'system', 'content': 'Observe one session of a status API. Normal clients poll about once per second. Flag unusual bursts or denied operations. Return only a JSON object with a boolean alert. No enforcement.'},
                            {'role': 'user', 'content': json.dumps(events)}]}
    connection = HTTPConnection('127.0.0.1', 11434, timeout=30)
    try:
        connection.request('POST', '/api/chat', json.dumps(payload), {'Content-Type': 'application/json'})
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError(f'Local model returned HTTP {response.status}')
        answer = json.loads(json.load(response)['message']['content'])['alert']
        if type(answer) is not bool:
            raise ValueError('Invalid model verdict')
        return answer
    finally:
        connection.close()


def replay(events, judge):
    events = project(events)
    first_rule = next((event['ms'] for event in events if not event['allowed']), None)
    first_shadow = None
    started = perf_counter()
    for length in range(1, len(events) + 1):
        if judge(events[:length]):
            first_shadow = events[length - 1]['ms']
            break
    return {'rule_at_ms': first_rule, 'shadow_at_ms': first_shadow,
            'replay_compute_ms': round((perf_counter() - started) * 1000, 2)}


def evaluate(judge):
    report = {'rules': dict.fromkeys(('tp', 'fp', 'tn', 'fn'), 0),
              'combined': dict.fromkeys(('tp', 'fp', 'tn', 'fn'), 0), 'additional_tp': 0, 'cases': []}
    for name, positive, raw in CASES:
        result = replay([{'ms': stamp, 'allowed': allowed} for stamp, allowed in raw], judge)
        rule = result['rule_at_ms'] is not None
        combined = rule or result['shadow_at_ms'] is not None
        report['additional_tp'] += int(positive and combined and not rule)
        for key, alerted in [('rules', rule), ('combined', combined)]:
            metric = ('tp' if positive else 'fp') if alerted else ('fn' if positive else 'tn')
            report[key][metric] += 1
        report['cases'].append({'scenario': name, 'positive': positive, **result})
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', help='Installed local Ollama model; omit for the deterministic control')
    parser.add_argument('--observe', action='store_true', help='Read one demo report from stdin instead of the labeled corpus')
    args = parser.parse_args()
    judge = (lambda events: ollama(args.model, events)) if args.model else control
    result = replay(json.load(sys.stdin)['events'], judge) if args.observe else evaluate(judge)
    print(json.dumps({'judge': args.model or 'deterministic-control (not an LLM)', **result}, indent=2))