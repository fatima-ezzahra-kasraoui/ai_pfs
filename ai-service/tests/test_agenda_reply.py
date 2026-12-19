import unittest
from datetime import datetime, timedelta, timezone

from app.agent.agenda_reply import checked_slots, is_agenda_reply, target_query


class AgendaReplyTests(unittest.TestCase):
    def setUp(self):
        self.start = datetime(2026, 12, 17, 10, tzinfo=timezone.utc)
        self.end = self.start + timedelta(hours=1)
    def check(self, events):
        return checked_slots(events, self.start, self.end, timezone.utc)
    def test_free(self):
        self.assertEqual(self.check([]), (True, []))
    def test_conflict(self):
        free, slots = self.check([{"start": self.start.isoformat(), "end": self.end.isoformat()}])
        self.assertFalse(free)
        self.assertEqual(slots[0][0], self.end)
    def test_unknown(self):
        for events in (None, [{}], [{}]*20):
            self.assertIsNone(self.check(events))
    def test_all_day(self):
        self.assertFalse(self.check([{"start":"2026-12-17", "end":"2026-12-18"}])[0])
    def test_transparent(self):
        self.assertTrue(self.check([{"busy":False}])[0])
    def test_routing(self):
        self.assertTrue(is_agenda_reply("Réponds au dernier e-mail reçu en vérifiant mon agenda"))
        self.assertFalse(is_agenda_reply("Réponds au dernier e-mail sans consulter mon agenda"))
        self.assertIsNone(target_query("Réponds au dernier e-mail de mon encadrant en vérifiant mon agenda"))
        self.assertEqual(target_query("Réponds au dernier e-mail de a@example.com en vérifiant mon agenda"), "from:a@example.com")

    def test_reported_requests(self):
        from app.agent.agenda_reply import calendar_form_args
        from app.agent.intent import classify
        read = "Affiche tous mes événements Google Calendar de cette semaine."
        self.assertTrue(classify(read).calendar_listing)
        reply = "Recherche mon dernier e-mail concernant une réunion, vérifie mes disponibilités et prépare une réponse."
        self.assertTrue(is_agenda_reply(reply))
        self.assertEqual(classify(reply).kind, "action")
        self.assertIn("meeting", target_query(reply))
        form = "Prépare la création dans mon agenda Google principal : Réunion — avancement du projet, le 2026-12-17, de 09:00 à 10:00. Vérifie les conflits et demande mon approbation avant toute création."
        self.assertEqual(classify(form).kind, "action")
        self.assertEqual(calendar_form_args(form)["summary"], "Réunion — avancement du projet")
        self.assertIsNone(calendar_form_args(form.replace("10:00", "08:00")))

    def test_draft_without_send(self):
        from app.agent.agenda_reply import draft_only
        from app.agent.intent import classify
        request = "Recherche mon dernier e-mail concernant une réunion, vérifie mes disponibilités et prépare une réponse professionnelle sans l’envoyer."
        self.assertTrue(is_agenda_reply(request))
        self.assertTrue(draft_only(request))
        self.assertEqual(classify(request).kind, "action")

    def test_expired_slot_alternatives(self):
        start = self.start.replace(hour=12, minute=30)
        end = start + timedelta(hours=1)
        free, slots = checked_slots([], start, end, timezone.utc, alternatives_only=True)
        self.assertFalse(free)
        self.assertEqual(slots[0][0], start.replace(hour=13, minute=0))
        self.assertIsNone(checked_slots([{}], start, end, timezone.utc, alternatives_only=True))

class VerifiedRecipientTests(unittest.TestCase):
    def test_single_sender(self):
        from app.agent.agenda_reply import verified_draft_recipient
        self.assertEqual(verified_draft_recipient({'From': 'Alice <alice@example.org>'}), 'alice@example.org')
        self.assertEqual(verified_draft_recipient({'From': 'alice@example.org', 'Reply-To': 'alice@example.org'}), 'alice@example.org')

    def test_ambiguous_sender(self):
        from app.agent.agenda_reply import verified_draft_recipient
        for headers in ({}, {'From': 'a@example.org, b@example.org'}, {'From': 'a@example.org', 'Reply-To': 'b@example.org'}, {'From': 'a@example.org\nBcc: b@example.org'}):
            self.assertIsNone(verified_draft_recipient(headers))

    def test_guard_retention(self):
        from app.agent.composition import split_composition, verified_recipient_after_guard
        draft = '```redaction\ntype: email\ndestinataire: a@example.org\nobjet: Réunion\n---\nBonjour, merci.\n```'
        self.assertEqual(verified_recipient_after_guard(draft, 'a@example.org'), 'a@example.org')
        self.assertIsNone(verified_recipient_after_guard(draft.replace('a@example.org', '[EMAIL]'), 'a@example.org'))
        self.assertIsNone(verified_recipient_after_guard(draft, 'b@example.org'))
        self.assertNotIn('to', split_composition(draft, 'Prépare une réponse')[1])
