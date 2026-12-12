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
////////////////////////////////////////////////////////////////////////////////

// Exercises the drawing, colour, filter, transform, quantisation and encoder
// APIs of libgd on small in-memory images. The input is interpreted as a
// sequence of operations.

#include <fuzzer/FuzzedDataProvider.h>

#include <cstddef>
#include <cstdint>
#include <cstdarg>
#include <cstdlib>
#include <string>
#include <vector>

#include "gd.h"
#include "gdfontg.h"
#include "gdfontl.h"
#include "gdfontmb.h"
#include "gdfonts.h"
#include "gdfontt.h"

namespace {

const int kMaxDim = 48;
const int kMaxOps = 48;

void SilentError(int, const char *, va_list) {}

int Coord(FuzzedDataProvider &s) {
  return s.ConsumeIntegralInRange<int>(-16, kMaxDim + 16);
}

int Color(FuzzedDataProvider &s, gdImagePtr im) {
  switch (s.ConsumeIntegralInRange<int>(0, 7)) {
    case 0:
      return gdStyled;
    case 1:
      return gdBrushed;
    case 2:
      return gdStyledBrushed;
    case 3:
      return gdTiled;
    case 4:
      return gdAntiAliased;
    case 5:
      return gdTransparent;
    default:
      break;
  }
  if (gdImageTrueColor(im)) {
    return gdTrueColorAlpha(s.ConsumeIntegral<uint8_t>(),
                            s.ConsumeIntegral<uint8_t>(),
                            s.ConsumeIntegral<uint8_t>(),
                            s.ConsumeIntegralInRange<int>(0, gdAlphaMax));
  }
  return s.ConsumeIntegralInRange<int>(-1, 256);
}

// A real colour: never one of the special brushed/styled/tiled values.
int PlainColor(FuzzedDataProvider &s, gdImagePtr im) {
  if (gdImageTrueColor(im)) {
    return gdTrueColorAlpha(s.ConsumeIntegral<uint8_t>(),
                            s.ConsumeIntegral<uint8_t>(),
                            s.ConsumeIntegral<uint8_t>(),
                            s.ConsumeIntegralInRange<int>(0, gdAlphaMax));
  }
  return s.ConsumeIntegralInRange<int>(0, 255);
}

gdImagePtr NewImage(FuzzedDataProvider &s) {
  const int w = s.ConsumeIntegralInRange<int>(1, kMaxDim);
  const int h = s.ConsumeIntegralInRange<int>(1, kMaxDim);
  gdImagePtr im =
      s.ConsumeBool() ? gdImageCreateTrueColor(w, h) : gdImageCreate(w, h);
  if (im == nullptr) return nullptr;
  if (!gdImageTrueColor(im)) {
    const int n = s.ConsumeIntegralInRange<int>(1, 16);
    for (int i = 0; i < n; i++) {
      gdImageColorAllocateAlpha(im, s.ConsumeIntegral<uint8_t>(),
                                s.ConsumeIntegral<uint8_t>(),
                                s.ConsumeIntegral<uint8_t>(),
                                s.ConsumeIntegralInRange<int>(0, gdAlphaMax));
    }
  }
  // Give the image some content.
  const std::vector<uint8_t> px = s.ConsumeBytes<uint8_t>(64);
  for (size_t i = 0; i < px.size(); i++) {
    const int c = gdImageTrueColor(im) ? (px[i] * 0x010305) & 0x7fffffff
                                       : px[i] % gdImageColorsTotal(im);
    gdImageSetPixel(im, (int)(i * 7) % w, (int)(i * 3) % h, c);
  }
  return im;
}

// Replaces *im with repl (if non-null) and frees the old one.
void Replace(gdImagePtr *im, gdImagePtr repl) {
  if (repl == nullptr || repl == *im) return;
  gdImageDestroy(*im);
  *im = repl;
}

void Encode(FuzzedDataProvider &s, gdImagePtr im) {
  int size = 0;
  void *out = nullptr;
  switch (s.ConsumeIntegralInRange<int>(0, 7)) {
    case 0:
      out = gdImageGifPtr(im, &size);
      break;
    case 1:
      out = gdImageBmpPtr(im, &size, s.ConsumeBool());
      break;
    case 2:
      out = gdImageWBMPPtr(im, &size, s.ConsumeIntegralInRange<int>(0, 255));
      break;
    case 3:
      out = gdImageGdPtr(im, &size);
      break;
    case 4:
      out = gdImageGd2Ptr(im, s.ConsumeIntegralInRange<int>(0, 64),
                          s.ConsumeIntegralInRange<int>(1, 2), &size);
      break;
    case 5:
      out = gdImageQoiPtr(im, &size);
      break;
    case 6: {
      // Animated GIF with two frames.
      out = gdImageGifAnimBeginPtr(im, &size, s.ConsumeBool(),
                                   s.ConsumeIntegralInRange<int>(-1, 3));
      if (out) gdFree(out);
      out = gdImageGifAnimAddPtr(im, &size, s.ConsumeBool(), 0, 0,
                                 s.ConsumeIntegralInRange<int>(0, 100),
                                 s.ConsumeIntegralInRange<int>(0, 4), nullptr);
      if (out) gdFree(out);
      gdImagePtr second = gdImageClone(im);
      if (second) {
        gdImageFlipHorizontal(second);
        out = gdImageGifAnimAddPtr(second, &size, s.ConsumeBool(), 0, 0,
                                   s.ConsumeIntegralInRange<int>(0, 100),
                                   s.ConsumeIntegralInRange<int>(0, 4), im);
        if (out) gdFree(out);
        gdImageDestroy(second);
      }
      out = gdImageGifAnimEndPtr(&size);
      break;
    }
    default: {
      // Round trip through the GIF decoder.
      out = gdImageGifPtr(im, &size);
      if (out && size > 0) {
        gdImagePtr back = gdImageCreateFromGifPtr(size, out);
        if (back) {
          gdImageCompare(im, back);
          gdImageDestroy(back);
        }
      }
      break;
    }
  }
  if (out) gdFree(out);
}

}  // namespace

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  gdSetErrorMethod(SilentError);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider s(data, size);

  gdImagePtr im = NewImage(s);
  if (im == nullptr) return 0;
  gdImagePtr aux = NewImage(s);
  if (aux == nullptr) {
    gdImageDestroy(im);
    return 0;
  }
  gdImagePtr brush = NewImage(s);
  gdImagePtr tile = NewImage(s);
  int style[8];
  for (int &v : style) v = s.ConsumeBool() ? gdTransparent : 0;
  gdImageSetStyle(im, style, 8);
  gdImageSetAntiAliased(im, 0);

  const gdFontPtr fonts[] = {gdFontGetGiant(), gdFontGetLarge(),
                             gdFontGetMediumBold(), gdFontGetSmall(),
                             gdFontGetTiny()};

  for (int op = 0; op < kMaxOps && s.remaining_bytes() > 0; op++) {
    const int opcode = s.ConsumeIntegralInRange<int>(0, 63);
    // The brush and the tile are attached only while a drawing primitive
    // runs. gdImageClone() deep-copies them and gdImageDestroy() does not
    // release the copies, so leaving them attached makes every clone leak.
    if (opcode <= 19) {
      if (brush) gdImageSetBrush(im, brush);
      if (tile) gdImageSetTile(im, tile);
    }
    switch (opcode) {
      case 0:
        gdImageSetPixel(im, Coord(s), Coord(s), Color(s, im));
        break;
      case 1:
        gdImageLine(im, Coord(s), Coord(s), Coord(s), Coord(s), Color(s, im));
        break;
      case 2:
        gdImageDashedLine(im, Coord(s), Coord(s), Coord(s), Coord(s),
                          Color(s, im));
        break;
      case 3:
        gdImageRectangle(im, Coord(s), Coord(s), Coord(s), Coord(s),
                         Color(s, im));
        break;
      case 4:
        gdImageFilledRectangle(im, Coord(s), Coord(s), Coord(s), Coord(s),
                               Color(s, im));
        break;
      case 5:
      case 6:
      case 7: {
        gdPoint pts[8];
        const int n = s.ConsumeIntegralInRange<int>(0, 8);
        for (int i = 0; i < n; i++) {
          pts[i].x = Coord(s);
          pts[i].y = Coord(s);
        }
        const int c = Color(s, im);
        const int which = s.ConsumeIntegralInRange<int>(0, 2);
        if (which == 0) {
          gdImagePolygon(im, pts, n, c);
        } else if (which == 1) {
          gdImageOpenPolygon(im, pts, n, c);
        } else {
          gdImageFilledPolygon(im, pts, n, c);
        }
        break;
      }
      case 8:
        gdImageArc(im, Coord(s), Coord(s), Coord(s), Coord(s),
                   s.ConsumeIntegralInRange<int>(-720, 720),
                   s.ConsumeIntegralInRange<int>(-720, 720), Color(s, im));
        break;
      case 9:
        gdImageFilledArc(im, Coord(s), Coord(s), Coord(s), Coord(s),
                         s.ConsumeIntegralInRange<int>(-720, 720),
                         s.ConsumeIntegralInRange<int>(-720, 720), Color(s, im),
                         s.ConsumeIntegralInRange<int>(0, 15));
        break;
      case 10:
        gdImageEllipse(im, Coord(s), Coord(s), Coord(s), Coord(s),
                       Color(s, im));
        break;
      case 11:
        gdImageFilledEllipse(im, Coord(s), Coord(s), Coord(s), Coord(s),
                             Color(s, im));
        break;
      case 12:
        // Flood fills are restricted to plain colours on an unclipped image:
        // with a clip rectangle or a styled/brushed/tiled colour the filled
        // pixels never take the new colour and the fill does not terminate.
        gdImageSetClip(im, 0, 0, gdImageSX(im) - 1, gdImageSY(im) - 1);
        gdImageFill(im, Coord(s), Coord(s), PlainColor(s, im));
        break;
      case 13:
        gdImageSetClip(im, 0, 0, gdImageSX(im) - 1, gdImageSY(im) - 1);
        gdImageFillToBorder(im, Coord(s), Coord(s), PlainColor(s, im),
                            PlainColor(s, im));
        break;
      case 14:
        gdImageSetThickness(im, s.ConsumeIntegralInRange<int>(0, 6));
        break;
      case 15:
        gdImageSetClip(im, Coord(s), Coord(s), Coord(s), Coord(s));
        break;
      case 16:
        gdImageAlphaBlending(im, s.ConsumeIntegralInRange<int>(0, 4));
        gdImageSaveAlpha(im, s.ConsumeBool());
        break;
      case 17:
        gdImageSetAntiAliasedDontBlend(im, PlainColor(s, im), PlainColor(s, im));
        break;
      case 18: {
        const gdFontPtr f = s.PickValueInArray(fonts);
        const int x = Coord(s), y = Coord(s), c = Color(s, im);
        if (s.ConsumeBool()) {
          gdImageChar(im, f, x, y, s.ConsumeIntegral<uint8_t>(), c);
        } else {
          gdImageCharUp(im, f, x, y, s.ConsumeIntegral<uint8_t>(), c);
        }
        break;
      }
      case 19: {
        const gdFontPtr f = s.PickValueInArray(fonts);
        const int x = Coord(s), y = Coord(s), c = Color(s, im);
        std::string text = s.ConsumeRandomLengthString(12);
        unsigned short wide[13] = {0};
        for (size_t i = 0; i < text.size(); i++) wide[i] = (uint8_t)text[i];
        switch (s.ConsumeIntegralInRange<int>(0, 3)) {
          case 0:
            gdImageString(im, f, x, y, (unsigned char *)text.c_str(), c);
            break;
          case 1:
            gdImageStringUp(im, f, x, y, (unsigned char *)text.c_str(), c);
            break;
          case 2:
            gdImageString16(im, f, x, y, wide, c);
            break;
          default:
            gdImageStringUp16(im, f, x, y, wide, c);
            break;
        }
        break;
      }
      case 20:
        gdImageCopy(im, aux, Coord(s), Coord(s), Coord(s), Coord(s), Coord(s),
                    Coord(s));
        break;
      case 21:
        gdImageCopyMerge(im, aux, Coord(s), Coord(s), Coord(s), Coord(s),
                         Coord(s), Coord(s),
                         s.ConsumeIntegralInRange<int>(-10, 110));
        break;
      case 22:
        gdImageCopyMergeGray(im, aux, Coord(s), Coord(s), Coord(s), Coord(s),
                             Coord(s), Coord(s),
                             s.ConsumeIntegralInRange<int>(-10, 110));
        break;
      case 23:
        gdImageCopyResized(im, aux, Coord(s), Coord(s), Coord(s), Coord(s),
                           Coord(s), Coord(s), Coord(s), Coord(s));
        break;
      case 24:
        gdImageCopyResampled(im, aux, Coord(s), Coord(s), Coord(s), Coord(s),
                             Coord(s), Coord(s), Coord(s), Coord(s));
        break;
      case 25:
        gdImageCopyRotated(im, aux, Coord(s), Coord(s), Coord(s), Coord(s),
                           Coord(s), Coord(s),
                           s.ConsumeIntegralInRange<int>(-720, 720));
        break;
      case 26:
        Replace(&im, gdImageClone(im));
        break;
      case 27:
        if (gdImageTrueColor(im)) {
          // NeuQuant is only used through the copying variant below: the
          // in-place conversion leaks its pixel rows with that method.
          gdImageTrueColorToPaletteSetMethod(
              im, s.ConsumeBool() ? GD_QUANT_DEFAULT : GD_QUANT_JQUANT,
              s.ConsumeIntegralInRange<int>(0, 10));
          gdImageTrueColorToPalette(im, s.ConsumeBool(),
                                    s.ConsumeIntegralInRange<int>(0, 300));
        } else {
          gdImagePaletteToTrueColor(im);
        }
        break;
      case 28:
        if (gdImageTrueColor(im)) {
          gdImageTrueColorToPaletteSetMethod(
              im, s.ConsumeIntegralInRange<int>(0, 3),
              s.ConsumeIntegralInRange<int>(0, 10));
          gdImagePtr pal = gdImageCreatePaletteFromTrueColor(
              im, s.ConsumeBool(), s.ConsumeIntegralInRange<int>(0, 300));
          if (pal) {
            gdImageColorMatch(im, pal);
            gdImageDestroy(pal);
          }
        }
        break;
      case 29:
        if (gdImageTrueColor(im)) {
          Replace(&im,
                  gdImageNeuQuant(im, s.ConsumeIntegralInRange<int>(0, 300),
                                  s.ConsumeIntegralInRange<int>(0, 31)));
        }
        break;
      case 30:
        gdImagePaletteCopy(im, aux);
        break;
      case 31: {
        const int r = s.ConsumeIntegral<uint8_t>();
        const int g = s.ConsumeIntegral<uint8_t>();
        const int b = s.ConsumeIntegral<uint8_t>();
        const int a = s.ConsumeIntegralInRange<int>(0, gdAlphaMax);
        switch (s.ConsumeIntegralInRange<int>(0, 8)) {
          case 0:
            gdImageColorAllocate(im, r, g, b);
            break;
          case 1:
            gdImageColorAllocateAlpha(im, r, g, b, a);
            break;
          case 2:
            gdImageColorClosest(im, r, g, b);
            break;
          case 3:
            gdImageColorClosestAlpha(im, r, g, b, a);
            break;
          case 4:
            gdImageColorClosestHWB(im, r, g, b);
            break;
          case 5:
            gdImageColorExact(im, r, g, b);
            gdImageColorExactAlpha(im, r, g, b, a);
            break;
          case 6:
            gdImageColorResolve(im, r, g, b);
            break;
          case 7:
            gdImageColorResolveAlpha(im, r, g, b, a);
            break;
          default:
            gdImageColorDeallocate(im, s.ConsumeIntegralInRange<int>(-1, 256));
            break;
        }
        break;
      }
      case 32:
        gdImageColorTransparent(im, PlainColor(s, im));
        break;
      case 33:
        gdImageColorReplace(im, PlainColor(s, im), PlainColor(s, im));
        break;
      case 34:
        gdImageColorReplaceThreshold(
            im, PlainColor(s, im), PlainColor(s, im),
            s.ConsumeFloatingPointInRange<float>(0.0f, 100.0f));
        break;
      case 35: {
        int src[4], dst[4];
        const int n = s.ConsumeIntegralInRange<int>(0, 4);
        for (int i = 0; i < n; i++) {
          src[i] = PlainColor(s, im);
          dst[i] = PlainColor(s, im);
        }
        gdImageColorReplaceArray(im, n, src, dst);
        break;
      }
      case 36:
        switch (s.ConsumeIntegralInRange<int>(0, 2)) {
          case 0:
            gdImageFlipHorizontal(im);
            break;
          case 1:
            gdImageFlipVertical(im);
            break;
          default:
            gdImageFlipBoth(im);
            break;
        }
        break;
      case 37: {
        gdRect r;
        r.x = Coord(s);
        r.y = Coord(s);
        r.width = Coord(s);
        r.height = Coord(s);
        Replace(&im, gdImageCrop(im, &r));
        break;
      }
      case 38:
        Replace(&im, gdImageCropAuto(im, s.ConsumeIntegralInRange<int>(0, 5)));
        break;
      case 39:
        Replace(&im,
                gdImageCropThreshold(
                    im, (unsigned int)Color(s, im),
                    s.ConsumeFloatingPointInRange<float>(0.0f, 100.0f)));
        break;
      case 40:
        gdImageSetInterpolationMethod(
            im, (gdInterpolationMethod)s.ConsumeIntegralInRange<int>(
                    0, GD_METHOD_COUNT));
        break;
      case 41:
        Replace(&im, gdImageScale(im, s.ConsumeIntegralInRange<int>(0, kMaxDim),
                                  s.ConsumeIntegralInRange<int>(0, kMaxDim)));
        break;
      case 42:
        Replace(&im, gdImageRotateInterpolated(
                         im, s.ConsumeFloatingPointInRange<float>(-720, 720),
                         PlainColor(s, im)));
        if (gdImageSX(im) > 2 * kMaxDim || gdImageSY(im) > 2 * kMaxDim) {
          Replace(&im, gdImageScale(im, kMaxDim, kMaxDim));
        }
        break;
      case 43: {
        double m[6], t[6];
        switch (s.ConsumeIntegralInRange<int>(0, 5)) {
          case 0:
            gdAffineRotate(m, s.ConsumeFloatingPointInRange<double>(-720, 720));
            break;
          case 1:
            gdAffineScale(m, s.ConsumeFloatingPointInRange<double>(-2, 2),
                          s.ConsumeFloatingPointInRange<double>(-2, 2));
            break;
          case 2:
            gdAffineShearHorizontal(
                m, s.ConsumeFloatingPointInRange<double>(-80, 80));
            break;
          case 3:
            gdAffineShearVertical(
                m, s.ConsumeFloatingPointInRange<double>(-80, 80));
            break;
          case 4:
            gdAffineTranslate(m, Coord(s), Coord(s));
            break;
          default:
            for (double &v : m)
              v = s.ConsumeFloatingPointInRange<double>(-2, 2);
            break;
        }
        gdAffineFlip(t, m, s.ConsumeBool(), s.ConsumeBool());
        gdAffineConcat(m, m, t);
        gdAffineInvert(t, m);
        gdAffineExpansion(m);
        gdAffineRectilinear(m);
        gdAffineEqual(m, t);
        gdRect area, bbox;
        area.x = 0;
        area.y = 0;
        area.width = gdImageSX(im);
        area.height = gdImageSY(im);
        if (gdTransformAffineBoundingBox(&area, m, &bbox) == GD_TRUE &&
            bbox.width > 0 && bbox.height > 0 && bbox.width <= 2 * kMaxDim &&
            bbox.height <= 2 * kMaxDim) {
          if (s.ConsumeBool()) {
            gdImagePtr dst = nullptr;
            if (gdTransformAffineGetImage(&dst, im, &area, m) == GD_TRUE) {
              Replace(&im, dst);
            } else if (dst) {
              gdImageDestroy(dst);
            }
          } else {
            gdTransformAffineCopy(aux, Coord(s), Coord(s), im, &area, m);
          }
        }
        break;
      }
      case 44:
        gdImagePixelate(im, s.ConsumeIntegralInRange<int>(-1, 8),
                        s.ConsumeIntegralInRange<int>(0, 2));
        break;
      case 45:
        gdImageScatter(im, s.ConsumeIntegralInRange<int>(-2, 8),
                       s.ConsumeIntegralInRange<int>(-2, 8));
        break;
      case 46: {
        int colors[4];
        for (int &c : colors) c = PlainColor(s, im);
        gdImageScatterColor(im, s.ConsumeIntegralInRange<int>(-2, 8),
                            s.ConsumeIntegralInRange<int>(-2, 8), colors,
                            s.ConsumeIntegralInRange<int>(0, 4));
        break;
      }
      case 47:
        gdImageSmooth(im, s.ConsumeFloatingPointInRange<float>(-10, 10));
        break;
      case 48:
        switch (s.ConsumeIntegralInRange<int>(0, 6)) {
          case 0:
            gdImageMeanRemoval(im);
            break;
          case 1:
            gdImageEmboss(im);
            break;
          case 2:
            gdImageGaussianBlur(im);
            break;
          case 3:
            gdImageEdgeDetectQuick(im);
            break;
          case 4:
            gdImageSelectiveBlur(im);
            break;
          case 5:
            gdImageGrayScale(im);
            break;
          default:
            gdImageNegate(im);
            break;
        }
        break;
      case 49:
        gdImageContrast(im, s.ConsumeFloatingPointInRange<double>(-200, 200));
        break;
      case 50:
        gdImageBrightness(im, s.ConsumeIntegralInRange<int>(-300, 300));
        break;
      case 51:
        gdImageColor(im, s.ConsumeIntegralInRange<int>(-300, 300),
                     s.ConsumeIntegralInRange<int>(-300, 300),
                     s.ConsumeIntegralInRange<int>(-300, 300),
                     s.ConsumeIntegralInRange<int>(-200, 200));
        break;
      case 52: {
        float filter[3][3];
        for (auto &row : filter)
          for (float &v : row)
            v = s.ConsumeFloatingPointInRange<float>(-4, 4);
        gdImageConvolution(im, filter,
                           s.ConsumeFloatingPointInRange<float>(-4, 4),
                           s.ConsumeFloatingPointInRange<float>(-64, 64));
        break;
      }
      case 53: {
        // The blur reads out of bounds when the radius is not smaller than
        // the image, so keep it below both dimensions.
        const int limit = gdImageSX(im) < gdImageSY(im) ? gdImageSX(im)
                                                        : gdImageSY(im);
        const int radius = s.ConsumeIntegralInRange<int>(0, 6);
        const double sigma = s.ConsumeFloatingPointInRange<double>(-1, 4);
        if (radius < limit) {
          Replace(&im, gdImageCopyGaussianBlurred(im, radius, sigma));
        }
        break;
      }
      case 54:
        gdImageSharpen(im, s.ConsumeIntegralInRange<int>(-50, 150));
        break;
      case 55:
        gdImageCompare(im, aux);
        break;
      case 56:
        gdImageInterlace(im, s.ConsumeBool());
        gdImageSetResolution(im, s.ConsumeIntegral<uint16_t>(),
                             s.ConsumeIntegral<uint16_t>());
        break;
      case 57:
        gdImageGetPixel(im, Coord(s), Coord(s));
        gdImageGetTrueColorPixel(im, Coord(s), Coord(s));
        break;
      case 58:
        gdImageAABlend(im);
        break;
      case 59:
        Replace(&im, gdImageSquareToCircle(
            im, s.ConsumeIntegralInRange<int>(1, kMaxDim)));
        break;
      case 60: {
        // Swap the working image and the auxiliary one.
        gdImagePtr tmp = im;
        im = aux;
        aux = tmp;
        gdImageSetStyle(im, style, 8);
        break;
      }
      default:
        Encode(s, im);
        break;
    }
    im->brush = nullptr;
    im->tile = nullptr;
  }

  Encode(s, im);

  gdImageDestroy(im);
  gdImageDestroy(aux);
  if (brush) gdImageDestroy(brush);
  if (tile) gdImageDestroy(tile);
  return 0;
}
