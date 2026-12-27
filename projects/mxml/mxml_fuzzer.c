// Copyright 2026 Google LLC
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
//
// libFuzzer harness for Mini-XML: load a string with options picked from
// the first two bytes (node type, SAX mode), then save, index, search and
// walk the tree.
#include <mxml.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int sax_stop_at;			// Stop parsing after this many events (0 = never)
static int sax_count;

static bool
sax_cb(void *cbdata, mxml_node_t *node, mxml_sax_event_t event)
{
  (void)cbdata;
  // Keep element nodes so a tree is built, like the documented SAX usage
  if (event == MXML_SAX_EVENT_ELEMENT_OPEN)
    mxmlRetain(node);
  sax_count ++;
  return (sax_stop_at == 0 || sax_count < sax_stop_at);
}

static mxml_type_t
type_cb(void *cbdata, mxml_node_t *node)
{
  (void)cbdata;
  const char *type = mxmlElementGetAttr(node, "type");
  if (!type)
    return (MXML_TYPE_TEXT);
  if (!strcmp(type, "integer"))
    return (MXML_TYPE_INTEGER);
  if (!strcmp(type, "real"))
    return (MXML_TYPE_REAL);
  if (!strcmp(type, "opaque"))
    return (MXML_TYPE_OPAQUE);
  return (MXML_TYPE_TEXT);
}

static void
error_cb(void *cbdata, const char *message)
{
  (void)cbdata;
  (void)message;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 2)
    return (0);

  uint8_t mode = data[0], stop = data[1];
  char *s = malloc(size - 1);
  if (!s)
    return (0);
  memcpy(s, data + 2, size - 2);
  s[size - 2] = '\0';

  mxml_options_t *options = mxmlOptionsNew();
  mxmlOptionsSetErrorCallback(options, error_cb, NULL);
  switch (mode & 3)
  {
    case 0 : mxmlOptionsSetTypeValue(options, MXML_TYPE_OPAQUE); break;
    case 1 : mxmlOptionsSetTypeValue(options, MXML_TYPE_TEXT); break;
    case 2 : mxmlOptionsSetTypeCallback(options, type_cb, NULL); break;
    default : mxmlOptionsSetTypeValue(options, MXML_TYPE_IGNORE); break;
  }
  if (mode & 4)
  {
    sax_stop_at = (mode & 8) ? stop : 0;
    sax_count = 0;
    mxmlOptionsSetSAXCallback(options, sax_cb, NULL);
  }
  if (mode & 16)
    mxmlOptionsSetWrapMargin(options, stop);

  mxml_node_t *tree = mxmlLoadString(NULL, options, s);
  if (tree)
  {
    char *out = mxmlSaveAllocString(tree, options);
    free(out);

    mxml_index_t *ind = mxmlIndexNew(tree, NULL, (mode & 32) ? "id" : NULL);
    if (ind)
    {
      mxmlIndexFind(ind, NULL, NULL);
      mxmlIndexFind(ind, "a", (mode & 32) ? "1" : NULL);
      mxmlIndexDelete(ind);
    }

    mxmlFindPath(tree, "*/a/b");
    for (mxml_node_t *node = tree; node; node = mxmlWalkNext(node, tree, MXML_DESCEND_ALL))
      (void)mxmlGetType(node);

    mxmlDelete(tree);
  }

  mxmlOptionsDelete(options);
  free(s);
  return (0);
}
