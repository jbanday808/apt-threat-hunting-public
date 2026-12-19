@load base/files/hash

# Hash observable file bytes in an authorized offline capture; do not extract files.
event file_new(f: fa_file)
    {
    Files::add_analyzer(f, Files::ANALYZER_SHA256);
    }
