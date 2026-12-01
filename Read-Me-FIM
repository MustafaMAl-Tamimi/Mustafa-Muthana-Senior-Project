This is the final part of my 3-piece SOC Analysis Toolkit. This one is a FIM (File Integrity Monitoring) tool that makes sure no changes have been made to a file,
which is a core aspect of the CIA triad (Confidentiality, Integrity, Availability), specifically Integrity.

The script creates a JSON file that keeps a log of various hashes of files and directories. Whenever we want to know if a change has been made, we run the script,
enter the file or directory we want to test, and the script will compare it against an existing baseline, aka a JSON file that contains the original file hashes.
If any changes are made, the new hashes will be different, and thus we can deduce that a change has been made.

To test this tool, we need to make a file or a directory with multiple files. We run the script and enter the directory or file we want to record in our baseline.
Then, we make a change to our files by changing a bit of the text, for example. When we run the script again, all the hashes will be compared against the
baseline stored in the JSON file. You will notice that a JSON file is automatically created after the initial run of the script.
