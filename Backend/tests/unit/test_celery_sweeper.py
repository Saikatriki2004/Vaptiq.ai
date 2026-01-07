from unittest.mock import MagicMock, AsyncMock
import pytest
import sys
import os
from datetime import datetime, timedelta

# Mock external dependencies
sys.modules['celery'] = MagicMock()
sys.modules['celery.Celery'] = MagicMock()
sys.modules['db'] = MagicMock()
sys.modules['tasks'] = MagicMock()

# Mock Backend.tasks explicitly
tasks_mock = MagicMock()
tasks_mock._refund_user = AsyncMock()
sys.modules['Backend.tasks'] = tasks_mock
sys.modules['tasks'] = tasks_mock

# Mock Backend.db explicitly
db_mock = MagicMock()
db_instance = MagicMock()
db_instance.is_connected = MagicMock(return_value=False)
db_instance.connect = AsyncMock()
db_instance.scan = MagicMock()
db_instance.scan.find_many = AsyncMock(return_value=[])
db_instance.scan.update = AsyncMock()
db_mock.db = db_instance
sys.modules['Backend.db'] = db_mock
sys.modules['db'] = db_mock

# Now we can import the function to test
# We need to make sure we import from the file path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../')))
from Backend.celery_config import _sweep_stale_scans_async

@pytest.fixture(autouse=True)
def reset_mocks():
    db_instance.scan.find_many.reset_mock()
    db_instance.scan.update.reset_mock()
    tasks_mock._refund_user.reset_mock()

@pytest.mark.asyncio
async def test_sweep_stale_scans_async_no_stale_scans():
    # Setup
    db_instance.scan.find_many.return_value = []

    # Execute
    result = await _sweep_stale_scans_async()

    # Verify
    assert result == {"swept_count": 0}
    db_instance.scan.find_many.assert_called_once()
    db_instance.scan.update.assert_not_called()
    tasks_mock._refund_user.assert_not_called()

@pytest.mark.asyncio
async def test_sweep_stale_scans_async_with_stale_scans():
    # Setup
    mock_scan = MagicMock()
    mock_scan.id = "scan-123"
    mock_scan.target = MagicMock()
    mock_scan.target.userId = "user-123"

    db_instance.scan.find_many.return_value = [mock_scan]

    # Execute
    result = await _sweep_stale_scans_async()

    # Verify
    assert result == {"swept_count": 1}
    db_instance.scan.find_many.assert_called_once()

    # Check that update was called
    db_instance.scan.update.assert_called_once_with(
        where={"id": "scan-123"},
        data={"status": "FAILED"}
    )

    # Check that refund was called
    tasks_mock._refund_user.assert_called_once_with(
        user_id="user-123",
        amount=10,
        scan_id="scan-123",
        reason="STALE_JOB_TIMEOUT (Worker crashed/redeployed)"
    )
