#define SIMPLE_SERIALIZE_DESERIALIZE_TESTS

#include "TestSupport.hpp"

BOOST_AUTO_TEST_SUITE(Simple_Serialize_Deserialize_test_suite);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    doSimpleSerializeDeserializeTest<Serializer, Deserializer>(16);
}

BOOST_AUTO_TEST_CASE(test_case_002)
{
    doSimpleSerializeDeserializeTest<Serializer, Deserializer>(24);
}

BOOST_AUTO_TEST_CASE(test_case_003)
{
    doSimpleSerializeDeserializeTest<Serializer, Deserializer>(32);
}

BOOST_AUTO_TEST_CASE(test_case_004)
{
    doCyclicSimpleSerializeDeserializeTest<Serializer, Deserializer>(16);
}

BOOST_AUTO_TEST_CASE(test_case_005)
{
    doCyclicSimpleSerializeDeserializeTest<Serializer, Deserializer>(24);
}

BOOST_AUTO_TEST_CASE(test_case_006)
{
    doCyclicSimpleSerializeDeserializeTest<Serializer, Deserializer>(32);
}

BOOST_AUTO_TEST_SUITE_END();
