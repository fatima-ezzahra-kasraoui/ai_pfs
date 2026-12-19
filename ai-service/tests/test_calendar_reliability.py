import unittest
from datetime import date, datetime
from unittest.mock import patch
from zoneinfo import ZoneInfo

from app.agent.agenda_reply import calendar_create_args, calendar_create_request, checked_slots
from app.agent.intent import classify
from app.agent.periods import parse_period


class CalendarReliabilityTests(unittest.TestCase):
    def test_exact_parameters(self):
        with patch.dict('os.environ', {'AGENT_TIMEZONE':'Africa/Casablanca'}):
            args = calendar_create_args('Crée un événement intitulé Test conflit le 17 décembre 2026 de 14h à 15h dans mon agenda Google principal.')
        self.assertEqual(args['summary'], 'Test conflit')
        self.assertEqual(args['start'], datetime(2026, 12, 17, 14, tzinfo=ZoneInfo('Africa/Casablanca')).isoformat())
        self.assertEqual(args['end'], datetime(2026, 12, 17, 15, tzinfo=ZoneInfo('Africa/Casablanca')).isoformat())
    def test_invalid(self):
        text = 'Crée un événement intitulé Test le 31 février 2026 de 14h à 15h dans mon agenda Google principal.'
        self.assertTrue(calendar_create_request(text))
        self.assertIsNone(calendar_create_args(text))
    def test_periods(self):
        today = date(2026,12,16)
        for text in ('17 décembre 2026', '2026-12-17'):
            p = parse_period(text,today)
            self.assertEqual((p.first,p.last),(date(2026,12,17),)*2)
        p = parse_period('cette semaine',today)
        self.assertEqual((p.first,p.last),(date(2026,12,14),date(2026,12,20)))
    def test_read(self):
        self.assertTrue(classify('Affiche tous mes événements Google Calendar de cette semaine.').calendar_listing)
    def test_offset_conflict(self):
        tz = ZoneInfo('Africa/Casablanca')
        a = datetime(2024,12,17,14,tzinfo=tz)
        b = datetime(2024,12,17,15,tzinfo=tz)
        self.assertFalse(checked_slots([{'start':'2024-12-17T13:00:00Z','end':'2024-12-17T14:00:00Z'}],a,b,tz)[0])
