"""
Test runner for Farviscan unit tests.

Runs all unit tests and provides comprehensive reporting.
"""

import unittest
import sys
import time
from pathlib import Path
from io import StringIO

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))


class TestResults:
    """Container for test results and statistics."""

    def __init__(self):
        self.total_tests = 0
        self.passed_tests = 0
        self.failed_tests = 0
        self.error_tests = 0
        self.skipped_tests = 0
        self.start_time = time.time()
        self.end_time = None
        self.test_modules = []

    def add_module_result(self, module_name, result):
        """Add results from a test module."""
        self.test_modules.append((module_name, result))
        self.total_tests += result.testsRun
        self.failed_tests += len(result.failures)
        self.error_tests += len(result.errors)
        self.skipped_tests += len(result.skipped) if hasattr(result, 'skipped') else 0
        self.passed_tests = self.total_tests - self.failed_tests - self.error_tests - self.skipped_tests

    def finalize(self):
        """Mark end time."""
        self.end_time = time.time()

    @property
    def duration(self):
        """Get test duration in seconds."""
        if self.end_time:
            return self.end_time - self.start_time
        return time.time() - self.start_time

    @property
    def success_rate(self):
        """Get success rate as percentage."""
        if self.total_tests == 0:
            return 0.0
        return (self.passed_tests / self.total_tests) * 100


def run_module_tests(module_name):
    """Run tests for a specific module."""
    print(f"Running tests for {module_name}...")

    # Discover tests in module
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromName(module_name)

    # Run tests
    stream = StringIO()
    runner = unittest.TextTestRunner(stream=stream, verbosity=2)
    result = runner.run(suite)

    # Print results
    output = stream.getvalue()
    if result.failures or result.errors:
        print(output)
    else:
        # Just print summary for successful modules
        print(f"  [+] {result.testsRun} tests passed")

    return result


def print_detailed_results(test_results):
    """Print detailed test results."""
    print("\n" + "=" * 70)
    print("DETAILED TEST RESULTS")
    print("=" * 70)

    for module_name, result in test_results.test_modules:
        status_icon = "[+]" if not (result.failures or result.errors) else "[-]"
        print(f"{status_icon} {module_name}: {result.testsRun} tests, "
              f"{len(result.failures)} failures, {len(result.errors)} errors")

        # Show failures
        if result.failures:
            for test, traceback in result.failures:
                print(f"  FAIL: {test}")
                # Print first few lines of traceback
                lines = traceback.split('\n')[:3]
                for line in lines:
                    print(f"    {line}")
                print()

        # Show errors
        if result.errors:
            for test, traceback in result.errors:
                print(f"  ERROR: {test}")
                lines = traceback.split('\n')[:3]
                for line in lines:
                    print(f"    {line}")
                print()


def print_summary(test_results):
    """Print test summary."""
    print("\n" + "=" * 70)
    print("TEST SUMMARY")
    print("=" * 70)

    print(f"Total Tests:     {test_results.total_tests}")
    print(f"Passed:          {test_results.passed_tests}")
    print(f"Failed:          {test_results.failed_tests}")
    print(f"Errors:          {test_results.error_tests}")
    print(f"Skipped:         {test_results.skipped_tests}")
    print(f"Success Rate:    {test_results.success_rate:.1f}%")
    print(f"Duration:        {test_results.duration:.2f} seconds")

    if test_results.failed_tests == 0 and test_results.error_tests == 0:
        print("\n[SUCCESS] ALL TESTS PASSED!")
    else:
        print(f"\n[FAILED] {test_results.failed_tests + test_results.error_tests} TESTS FAILED")

    return test_results.failed_tests == 0 and test_results.error_tests == 0


def main():
    """Main test runner function."""
    print("Farviscan Unit Test Suite")
    print("=" * 50)

    # List of test modules to run
    test_modules = [
        'test_base_scanner',
        'test_network_utils',
        'test_host_discovery'
    ]

    test_results = TestResults()

    # Run each test module
    for module in test_modules:
        try:
            result = run_module_tests(module)
            test_results.add_module_result(module, result)
        except Exception as e:
            print(f"[-] Failed to run {module}: {e}")
            # Create dummy result for failed module
            class DummyResult:
                def __init__(self):
                    self.testsRun = 0
                    self.failures = [('Module Load Error', str(e))]
                    self.errors = []
                    self.skipped = []

            test_results.add_module_result(module, DummyResult())

    test_results.finalize()

    # Print results
    if test_results.failed_tests > 0 or test_results.error_tests > 0:
        print_detailed_results(test_results)

    success = print_summary(test_results)

    return 0 if success else 1


if __name__ == '__main__':
    sys.exit(main())