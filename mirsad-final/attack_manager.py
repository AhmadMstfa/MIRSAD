"""Active-attack bookkeeping for the Red Team console.

Holds the running attack instances so app.py doesn't need a module-level dict,
and keeps failed ones around long enough for the console to show why they
failed.
"""

from attacks import ATTACK_REGISTRY


class AttackManager:
    def __init__(self):
        self._attacks = {}   # name -> instance, running or finished

    def start(self, name):
        if name not in ATTACK_REGISTRY:
            return {'error': 'unknown attack'}, 404
        current = self._attacks.get(name)
        if current is not None and current.is_running():
            return {'status': 'already_running', 'attack': name}, 200

        instance = ATTACK_REGISTRY[name]()
        instance.start()
        self._attacks[name] = instance
        return {'status': 'started', 'attack': name}, 200

    def stop(self, name):
        instance = self._attacks.get(name)
        if instance is None:
            return {'error': 'attack not running', 'attack': name}, 404
        instance.stop()
        return {'status': 'stopped', 'attack': name}, 200

    def active_names(self):
        return [name for name, a in self._attacks.items() if a.is_running()]

    def connected_names(self):
        """Attacks that are running and actually reached MAVProxy.

        The dashboard bridge uses this: an attack thread that never got a
        heartbeat is not injecting anything, so it should not look like one.
        """
        return [name for name, a in self._attacks.items() if a.is_running() and a.connected]

    def status_detail(self):
        return {
            name: {
                'state': a.state,
                'error': a.last_error,
                'connected': a.connected,
                'send_errors': a.send_errors,
            }
            for name, a in self._attacks.items()
        }
