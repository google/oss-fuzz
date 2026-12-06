#!/bin/bash -eu
# Copyright 2022 Google LLC.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
################################################################################

cd $SRC/airflow
# Build and install project (using current CFLAGS, CXXFLAGS).
pip3 install --upgrade pip
pip3 install colorlog
pip3 install ./task-sdk ./airflow-core .

# Build fuzzers in $OUT.
cd $SRC
AIRFLOW_PATH=$(python3 -c "import os, airflow; print(os.path.dirname(airflow.__file__))")
CONFIG_TEMPLATES_PATH="$AIRFLOW_PATH/config_templates"
compile_python_fuzzer dag_fuzz.py --add-data "$CONFIG_TEMPLATES_PATH:airflow/config_templates" --add-data "$AIRFLOW_PATH/provider_info.schema.json:airflow" --add-data "$AIRFLOW_PATH/customized_form_field_behaviours.schema.json:airflow" --add-data "$AIRFLOW_PATH/serialization/schema.json:airflow/serialization" --hidden-import="airflow.utils.log.timezone_aware" --hidden-import="aiosqlite" --hidden-import="airflow.sdk.serde.serializers"
