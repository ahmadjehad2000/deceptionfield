"""The plan the agent end-to-end tests save never sends a decoy file to the host's real documents folder."""
import pytest
from agent_e2e import e2e_plan

from deceptionfield import decoys

SHARED = {"id": "e2e", "title": "E2E", "surface": "endpoint", "filename": "e2e.txt", "location": "shared",
          "text": "Synthetic.", "audience": "restricted"}


def test_template_endpoint_items_are_left_out():
    template = decoys.template_plan("A", "healthcare")
    assert {item["surface"] for item in template} == {"network", "endpoint"}
    assert e2e_plan(template) == [item for item in template if item["surface"] == "network"]
    assert e2e_plan(template, [SHARED])[-1] == SHARED


@pytest.mark.parametrize("item", [{**SHARED, "location": "documents"}, {**SHARED, "surface": "network"}])
def test_an_endpoint_item_outside_the_temporary_shared_folder_is_refused(item):
    with pytest.raises(ValueError):
        e2e_plan(decoys.template_plan("A", "healthcare"), [item])
