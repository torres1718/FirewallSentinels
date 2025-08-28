rule DummyExample
{
    strings:
        $a = "dummy_string"
    condition:
        $a
}

rule test_text_file {
    strings:
        $test = "simple test"
    condition:
        $test
}