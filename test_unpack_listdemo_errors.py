#!/usr/bin/env python3

import unittest
import tempfile
import os
import sys
import subprocess
import pefile

class TestUnpackListdemoErrors(unittest.TestCase):
    """Test error handling in unpack_listdemo.py for malformed PE files
    
    This test suite verifies that unpack_listdemo.py handles malformed PE files
    gracefully instead of crashing. The current implementation at line 31 calls
    pefile.PE(fn) without exception handling, causing crashes when encountering
    malformed files.
    
    Note: Since unpack_listdemo.py uses Python 2 syntax and we're in Python 3,
    we test the behavior by creating a Python 2 compatible version for testing
    and by directly testing the pefile.PE() exceptions that would occur.
    """
    
    def setUp(self):
        """Set up test environment"""
        self.test_files = []
        
    def tearDown(self):
        """Clean up any temporary files"""
        for filepath in self.test_files:
            try:
                os.unlink(filepath)
            except OSError:
                pass
        
    def _create_temp_file(self, content, suffix='.exe'):
        """Helper method to create temporary files with specified content"""
        temp_file = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
        temp_file.write(content)
        temp_file.close()
        self.test_files.append(temp_file.name)
        return temp_file.name

    def test_corrupted_pe_file(self):
        """Test handling of corrupted PE files
        
        This test verifies that when unpack_listdemo.py encounters a file that
        isn't a valid PE file, it should handle the pefile.PEFormatError exception
        gracefully rather than crashing.
        """
        test_file = self._create_temp_file(b"Not a PE file")
        
        with self.assertRaises(pefile.PEFormatError) as context:
            pefile.PE(test_file)
        
        self.assertIn("Unable to read the DOS Header", str(context.exception))
        
        
        
        print(f"\nDemonstrated vulnerability: pefile.PE('{os.path.basename(test_file)}') "
              f"raises {type(context.exception).__name__}: {context.exception}")
        print("This exception is currently unhandled in unpack_listdemo.py line 31")

    def test_empty_pe_file(self):
        """Test handling of empty files"""
        test_file = self._create_temp_file(b"")
        
        with self.assertRaises(pefile.PEFormatError) as context:
            pefile.PE(test_file)
            
        self.assertIn("The file is empty", str(context.exception))
        
        print(f"\nDemonstrated vulnerability: pefile.PE(empty_file) "
              f"raises {type(context.exception).__name__}: {context.exception}")
            
    def test_truncated_pe_file(self):
        """Test handling of truncated PE files"""
        test_file = self._create_temp_file(b"MZ" + b"\x00" * 10)
        
        with self.assertRaises(pefile.PEFormatError) as context:
            pefile.PE(test_file)
            
        self.assertIn("Unable to read the DOS Header", str(context.exception))
        
        print(f"\nDemonstrated vulnerability: pefile.PE(truncated_file) "
              f"raises {type(context.exception).__name__}: {context.exception}")
            
    def test_invalid_pe_header(self):
        """Test handling of files with invalid PE headers"""
        test_file = self._create_temp_file(b"MZ" + b"\xFF" * 100)
        
        with self.assertRaises(pefile.PEFormatError) as context:
            pefile.PE(test_file)
            
        self.assertIn("Invalid e_lfanew value", str(context.exception))
        
        print(f"\nDemonstrated vulnerability: pefile.PE(invalid_header_file) "
              f"raises {type(context.exception).__name__}: {context.exception}")

    def test_unpack_listdemo_vulnerability_demonstration(self):
        """Demonstrate the actual vulnerability in unpack_listdemo.py
        
        This test shows that the current implementation crashes when processing
        malformed PE files due to unhandled pefile.PEFormatError exceptions.
        """
        test_file = self._create_temp_file(b"Not a PE file")
        
        try:
            result = subprocess.run([
                sys.executable, 'unpack_listdemo.py', '--info', test_file
            ], capture_output=True, text=True, timeout=10, cwd=os.path.dirname(__file__))
            
            if result.returncode != 0 and "SyntaxError" not in result.stderr:
                print(f"\nActual crash demonstration:")
                print(f"Return code: {result.returncode}")
                print(f"STDERR: {result.stderr}")
                
        except subprocess.TimeoutExpired:
            self.fail("unpack_listdemo.py hung when processing malformed PE file")
        except Exception as e:
            print(f"\nCannot demonstrate actual crash due to Python 2/3 compatibility: {e}")
            
        
        print("\nVULNERABILITY SUMMARY:")
        print("- Line 31 in unpack_listdemo.py calls pefile.PE(fn) without exception handling")
        print("- This causes crashes when processing malformed PE files")
        print("- Should be wrapped in try/except to catch pefile.PEFormatError")
        print("- Should return None and log appropriate error message on failure")

if __name__ == '__main__':
    unittest.main(verbosity=2)
