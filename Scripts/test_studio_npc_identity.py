import unittest
from resource_upgrade_catalog import npc_identity_rows,NPC

class NpcIdentityTests(unittest.TestCase):
    def test_special_rows_preserved(self):
        tables={"NmlNpcParam":(None,[{NPC:"NpcNmlAnt00"}]),
                "SpNpcParam":(None,[{NPC:"NpcSpTkk"},{NPC:"NpcSpTkk"},{NPC:"NpcSpRcm"},{NPC:"NpcSpRcm"}])}
        identities,sources=npc_identity_rows(tables)
        self.assertEqual(len(identities),3)
        self.assertEqual(len(sources),5)
        self.assertEqual([r["row_index"] for r in sources if r["res_name"]=="NpcSpTkk"],[0,1])
        self.assertEqual(identities["NpcNmlAnt00"]["npc_key"],"ant00")
    def test_normal_duplicate_rejected(self):
        tables={"NmlNpcParam":(None,[{NPC:"NpcNmlAnt00"}]*2),"SpNpcParam":(None,[])}
        with self.assertRaises(ValueError):
            npc_identity_rows(tables)
if __name__=="__main__":
    unittest.main()
