// Copyright 2023 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

package com.example;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import com.code_intelligence.jazzer.junit.FuzzTest;

import org.apache.hadoop.io.serializer.*;
import org.apache.hadoop.io.DataInputBuffer;
import org.apache.hadoop.io.DataOutputBuffer;
import org.apache.hadoop.io.MapWritable;
import org.apache.hadoop.io.Text;

import java.io.IOException;


class WritableSerializationFuzzer {
    @FuzzTest
    void myFuzzTest(FuzzedDataProvider data) {
        String s = data.consumeString(5000);
        byte[] d = data.consumeRemainingAsBytes();

        Serialization ser = new WritableSerialization();
        try {
            Serializer<MapWritable> serializer = ser.getSerializer(MapWritable.class);
            DataOutputBuffer dob = new DataOutputBuffer();
            serializer.open(dob);
            MapWritable map = new MapWritable();
            map.put(new Text(s), new Text(s));
            serializer.serialize(map);
            serializer.close();

            Deserializer<MapWritable> deserializer = ser.getDeserializer(MapWritable.class);
            DataInputBuffer dib = new DataInputBuffer();
            dib.reset(d, d.length);
            deserializer.open(dib);
            deserializer.deserialize(null);
            deserializer.close();
        } catch (IOException e) {
        } catch (ClassCastException | IndexOutOfBoundsException | NegativeArraySizeException | NullPointerException e) {
            // Need to catch in order to find more interesting findings.
        } catch (RuntimeException e) {
            // Hadoop wraps the error if the input names a type that is unknown or cannot be instantiated.
            if (!(e.getCause() instanceof NullPointerException || e.getCause() instanceof ReflectiveOperationException)) {
                throw e;
            }
        }
    }
}