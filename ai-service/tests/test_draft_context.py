import unittest

from app.agent.composition import split_composition
from app.agent.draft_context import generic_report_draft, use_history_for_intent
from app.agent.intent import classify


class DraftContextTests(unittest.TestCase):
    def test_new(self):
        self.assertFalse(use_history_for_intent(classify('Rédige un nouvel e-mail professionnel pour demander un rapport.')))
    def test_edit(self):
        self.assertTrue(use_history_for_intent(classify('Raccourcis le brouillon.')))
    def test_report(self):
        text = generic_report_draft('Rédige un nouvel e-mail professionnel pour demander un rapport.')
        _, draft = split_composition(text, 'Rédige un nouvel e-mail professionnel pour demander un rapport.')
        self.assertEqual(draft['subject'], 'Demande de transmission du rapport')
        self.assertNotIn('to', draft)
        self.assertNotIn('mensuel', draft['body'])
        self.assertNotIn('AgentShield', draft['body'])
    def test_specific(self):
        self.assertIsNone(generic_report_draft('Rédige un e-mail pour demander un rapport de mai.'))
    def test_other(self):
        self.assertIsNone(generic_report_draft('Réponds au dernier e-mail concernant une réunion.'))
