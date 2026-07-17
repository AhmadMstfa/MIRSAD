"""Keeps active-attack state in one place instead of a global dict scattered
through app.py: start / stop / status / per-attack state (AttackState)."""

from attacks import ATTACK_REGISTRY


class AttackManager:
    def __init__(self):
        self._active = {}   # name -> attack instance

    def start(self, name):
        if name not in ATTACK_REGISTRY:
            return {'error': 'unknown attack'}, 404
        if name in self._active and self._active[name].is_running():
            return {'status': 'already_running', 'attack': name}, 200

        instance = ATTACK_REGISTRY[name]()
        instance.start()
        self._active[name] = instance
        return {'status': 'started', 'attack': name}, 200

    def stop(self, name):
        instance = self._active.get(name)
        if instance:
            instance.stop()
            del self._active[name]
        return {'status': 'stopped', 'attack': name}, 200

    def active_names(self):
        # Drop any attack that failed or finished from the active list.
        dead = [n for n, a in self._active.items() if not a.is_running()]
        for n in dead:
            del self._active[n]
        return list(self._active.keys())

    def status_detail(self):
        return {
            name: {'state': attack.state, 'error': attack.last_error}
            for name, attack in self._active.items()
        }
