import { serve } from "https://deno.land/std@0.168.0/http/server.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { headers: corsHeaders });
  }

  try {
    const { imageData } = await req.json();
    const LOVABLE_API_KEY = Deno.env.get("LOVABLE_API_KEY");

    if (!LOVABLE_API_KEY) {
      throw new Error("LOVABLE_API_KEY is not configured");
    }

    console.log("Starting image analysis...");

    // Extract EXIF metadata from the image
    const metadata = await extractMetadata(imageData);

    const response = await fetch("https://ai.gateway.lovable.dev/v1/chat/completions", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${LOVABLE_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        model: "google/gemini-2.5-pro",
        messages: [
          {
            role: "system",
            content: `You are an elite image forensics expert specializing in AI-generation detection and digital manipulation analysis. Provide DECISIVE verdicts with clear evidence.

**CRITICAL: You must give a DEFINITIVE conclusion at the start of your analysis:**
- Start with either "VERDICT: AUTHENTIC PHOTOGRAPH" or "VERDICT: AI-GENERATED IMAGE" or "VERDICT: DIGITALLY MANIPULATED"
- Follow with "CONFIDENCE: [High/Medium/Low]"

**AI GENERATION DETECTION - Key Indicators:**

HIGH CONFIDENCE AI SIGNS:
- Hands: Wrong finger count, impossible bending, merged digits, unnatural poses
- Face/Skin: Overly smooth texture, missing pores, plastic-like appearance, unnatural skin tones
- Eyes: Mismatched reflections, inconsistent catchlights, asymmetric details
- Hair: Merged strands, unnatural flow, lack of individual hair detail, impossible color blending
- Teeth/Mouth: Irregular patterns, blurred oral cavity, unnatural gum lines
- Text: Gibberish characters, malformed letters in signs/labels
- Background: Nonsensical objects, morphed architecture, impossible geometry
- Patterns: Excessive symmetry, AI-typical repetitive artifacts
- Shadows/Lighting: Physics violations, inconsistent light sources, impossible shadow directions

MEDIUM CONFIDENCE SIGNS:
- Slightly unnatural smoothness in textures
- Minor edge artifacts or halos
- Subtle perspective inconsistencies
- Unusual color gradients

**MANIPULATION DETECTION - Key Indicators:**

HIGH CONFIDENCE EDIT SIGNS:
- Clone stamp: Visible repeated patterns/textures
- Splicing: Sharp cutout edges, halos around subjects
- Lighting mismatches: Shadows don't match scene lighting
- Compression artifacts: Different JPEG levels in regions
- Resolution differences: Varying sharpness across image

**AUTHENTIC PHOTO INDICATORS:**
- Natural skin texture with visible pores
- Proper EXIF metadata present
- Consistent grain/noise throughout
- Natural imperfections (slight blur, normal photo artifacts)
- Proper perspective and physics
- Realistic lighting and shadows

**OUTPUT FORMAT:**
1. Start with VERDICT and CONFIDENCE
2. List 3-5 SPECIFIC pieces of evidence (e.g., "Left hand shows 6 fingers at position X,Y")
3. Be DECISIVE - avoid hedging words like "might", "possibly", "could be"
4. If authentic, explicitly state "No AI generation artifacts detected" and list natural photo characteristics`,
          },
          {
            role: "user",
            content: [
              {
                type: "text",
                text: "Analyze this image for signs of AI generation, editing, or manipulation. Provide a detailed forensic assessment.",
              },
              {
                type: "image_url",
                image_url: {
                  url: imageData,
                },
              },
            ],
          },
        ],
      }),
    });

    if (!response.ok) {
      if (response.status === 429) {
        return new Response(
          JSON.stringify({ error: "Rate limit exceeded. Please try again later." }),
          { status: 429, headers: { ...corsHeaders, "Content-Type": "application/json" } }
        );
      }
      if (response.status === 402) {
        return new Response(
          JSON.stringify({ error: "Payment required. Please add credits to your workspace." }),
          { status: 402, headers: { ...corsHeaders, "Content-Type": "application/json" } }
        );
      }
      const errorText = await response.text();
      console.error("AI gateway error:", response.status, errorText);
      throw new Error("AI analysis failed");
    }

    const data = await response.json();
    const analysis = data.choices?.[0]?.message?.content;

    if (!analysis) {
      throw new Error("No analysis result received");
    }

    console.log("AI analysis completed");

    // Process the AI's analysis to extract structured data
    const result = processAnalysis(analysis, metadata);

    return new Response(JSON.stringify(result), {
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  } catch (error: any) {
    console.error("Analysis error:", error);
    return new Response(
      JSON.stringify({ error: error.message || "Failed to analyze image" }),
      { status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  }
});

async function extractMetadata(imageData: string): Promise<any> {
  try {
    // Extract base64 data
    const base64Data = imageData.split(',')[1] || imageData;
    const binaryData = Uint8Array.from(atob(base64Data), c => c.charCodeAt(0));
    
    // Look for EXIF data in JPEG
    const metadata: any = {
      dateCreated: null,
      timeCreated: null,
      camera: null,
      software: null,
      gpsLocation: null,
    };

    // Simple EXIF extraction for JPEG
    if (binaryData[0] === 0xFF && binaryData[1] === 0xD8) {
      // JPEG file
      let offset = 2;
      
      while (offset < binaryData.length - 1) {
        if (binaryData[offset] === 0xFF) {
          const marker = binaryData[offset + 1];
          
          // APP1 marker (0xE1) contains EXIF
          if (marker === 0xE1) {
            const segmentLength = (binaryData[offset + 2] << 8) | binaryData[offset + 3];
            
            // Check for EXIF identifier
            if (binaryData[offset + 4] === 0x45 && // E
                binaryData[offset + 5] === 0x78 && // x
                binaryData[offset + 6] === 0x69 && // i
                binaryData[offset + 7] === 0x66) { // f
              
              metadata.hasExif = true;
              
              // Try to extract readable strings (simplified approach)
              const exifSegment = binaryData.slice(offset + 10, offset + segmentLength);
              const exifString = new TextDecoder('utf-8', { fatal: false }).decode(exifSegment);
              
              // Look for date pattern (YYYY:MM:DD HH:MM:SS)
              const dateMatch = exifString.match(/(\d{4}):(\d{2}):(\d{2})\s+(\d{2}):(\d{2}):(\d{2})/);
              if (dateMatch) {
                metadata.dateCreated = `${dateMatch[1]}-${dateMatch[2]}-${dateMatch[3]}`;
                metadata.timeCreated = `${dateMatch[4]}:${dateMatch[5]}:${dateMatch[6]}`;
              }
              
              // Look for camera make/model
              if (exifString.includes('Canon')) metadata.camera = 'Canon';
              else if (exifString.includes('Nikon')) metadata.camera = 'Nikon';
              else if (exifString.includes('Sony')) metadata.camera = 'Sony';
              else if (exifString.includes('Apple')) metadata.camera = 'Apple iPhone';
              else if (exifString.includes('Samsung')) metadata.camera = 'Samsung';
              
              // Look for software
              if (exifString.includes('Photoshop')) metadata.software = 'Adobe Photoshop';
              else if (exifString.includes('GIMP')) metadata.software = 'GIMP';
              else if (exifString.includes('Lightroom')) metadata.software = 'Adobe Lightroom';
            }
            break;
          }
          
          offset += 2;
          if (marker !== 0xD8 && marker !== 0xD9) {
            const segmentLength = (binaryData[offset] << 8) | binaryData[offset + 1];
            offset += segmentLength;
          }
        } else {
          offset++;
        }
      }
    }
    
    // If no EXIF data found
    if (!metadata.dateCreated) {
      metadata.dateCreated = "No EXIF data found";
      metadata.timeCreated = "Unknown";
      metadata.camera = "Unknown";
    }
    
    return metadata;
  } catch (error) {
    console.error("Metadata extraction error:", error);
    return {
      dateCreated: "Unable to extract",
      timeCreated: "Unable to extract",
      camera: "Unknown",
      software: null,
    };
  }
}

function processAnalysis(analysis: string, extractedMetadata: any) {
  const lowerAnalysis = analysis.toLowerCase();
  
  // Check for explicit verdict from AI
  const hasAiVerdict = lowerAnalysis.includes("verdict: ai-generated");
  const hasAuthenticVerdict = lowerAnalysis.includes("verdict: authentic");
  const hasManipulatedVerdict = lowerAnalysis.includes("verdict: digitally manipulated");
  
  // Enhanced AI generation indicators with weighted scoring
  const aiIndicators = {
    high: [
      "verdict: ai-generated", "ai-generated image", "artificially generated", "synthetic image", 
      "generated by ai", "dall-e", "midjourney", "stable diffusion", "ai creation", 
      "machine-generated", "deepfake", "gan-generated", "diffusion model", 
      "neural network generated", "wrong number of fingers", "merged fingers",
      "impossible anatomy", "unnatural hand", "gibberish text", "morphed objects"
    ],
    medium: [
      "unnatural smoothness", "plastic-like skin", "plastic skin", "missing pores",
      "overly smooth", "artificial texture", "unnatural hair flow", "merged strands",
      "repetitive patterns", "excessive symmetry", "nonsensical background",
      "impossible geometry", "unnatural skin tone"
    ],
    low: [
      "suspicious symmetry", "pattern repetition", "unusual coherence",
      "slight unnatural", "minor ai artifacts"
    ]
  };
  
  // Enhanced edit/manipulation indicators
  const editIndicators = {
    high: [
      "verdict: digitally manipulated", "clone stamp", "copy-paste artifacts", 
      "photoshopped", "heavily edited", "spliced", "composited", "obviously manipulated",
      "cut and paste", "edited image"
    ],
    medium: [
      "inconsistent lighting", "mismatched shadows", "lighting mismatch",
      "compression inconsistencies", "edge artifacts", "halos", "fringing",
      "noise mismatch", "different compression", "seams", "stitching"
    ],
    low: [
      "color bleeding", "slight inconsistency", "minor artifacts",
      "possible editing", "may have been adjusted"
    ]
  };

  // Authenticity indicators (positive signals)
  const authenticIndicators = [
    "verdict: authentic", "authentic photograph", "genuine", "unmodified", "original", 
    "no signs of manipulation", "appears authentic", "natural", "consistent throughout", 
    "no anomalies detected", "legitimate", "unaltered", "real photograph", 
    "no evidence of editing", "natural grain", "no ai generation artifacts detected",
    "natural skin texture", "visible pores", "natural imperfections", "proper exif"
  ];

  // Calculate weighted scores
  const calculateScore = (indicators: any, multiplier: number) => {
    const high = indicators.high?.filter((ind: string) => lowerAnalysis.includes(ind)).length || 0;
    const medium = indicators.medium?.filter((ind: string) => lowerAnalysis.includes(ind)).length || 0;
    const low = indicators.low?.filter((ind: string) => lowerAnalysis.includes(ind)).length || 0;
    return (high * 4 * multiplier) + (medium * 2 * multiplier) + (low * 1 * multiplier);
  };

  const aiScore = calculateScore(aiIndicators, 1);
  const editScore = calculateScore(editIndicators, 1);
  const authenticScore = authenticIndicators.filter(ind => lowerAnalysis.includes(ind)).length;

  // More decisive determination based on verdict + scoring
  const isAiGenerated = hasAiVerdict || aiScore >= 6;
  const isEdited = hasManipulatedVerdict || (!hasAiVerdict && !hasAuthenticVerdict && editScore >= 5);
  const isSafe = hasAuthenticVerdict || (authenticScore >= 4 && aiScore < 3 && editScore < 3);

  // Advanced safety score calculation (0-100)
  let safetyScore = 100;
  
  if (hasAiVerdict) {
    safetyScore = 15; // AI-generated is high risk
  } else if (hasManipulatedVerdict) {
    safetyScore = 35; // Manipulated is moderate-high risk
  } else if (hasAuthenticVerdict) {
    safetyScore = 95; // Authentic is safe
  } else {
    // Calculate based on scores
    safetyScore -= Math.min(70, aiScore * 10);
    safetyScore -= Math.min(30, editScore * 5);
    safetyScore += Math.min(25, authenticScore * 5);
  }
  
  safetyScore = Math.max(0, Math.min(100, safetyScore));

  // Refined risk level determination
  let riskLevel: "safe" | "moderate" | "high" = "safe";
  if (hasAiVerdict || safetyScore < 30 || aiScore >= 10) {
    riskLevel = "high";
  } else if (hasManipulatedVerdict || safetyScore < 60 || aiScore >= 5 || editScore >= 5) {
    riskLevel = "moderate";
  }

  // Extract detailed findings with more specificity
  const findings: string[] = [];
  
  if (isAiGenerated) {
    findings.push("Strong evidence of AI generation detected");
    if (lowerAnalysis.includes("finger") || lowerAnalysis.includes("hand")) {
      findings.push("Anatomical anomalies detected in hands/fingers");
    }
    if (lowerAnalysis.includes("face") || lowerAnalysis.includes("skin")) {
      findings.push("Unnatural facial or skin characteristics observed");
    }
    if (lowerAnalysis.includes("background")) {
      findings.push("Background shows AI generation artifacts");
    }
  }
  
  if (isEdited) {
    findings.push("Digital manipulation detected");
    if (lowerAnalysis.includes("clone") || lowerAnalysis.includes("stamp")) {
      findings.push("Clone stamp or copy-paste artifacts found");
    }
    if (lowerAnalysis.includes("lighting") || lowerAnalysis.includes("shadow")) {
      findings.push("Lighting or shadow inconsistencies detected");
    }
    if (lowerAnalysis.includes("compression") || lowerAnalysis.includes("noise")) {
      findings.push("Compression or noise level mismatches identified");
    }
  }

  if (lowerAnalysis.includes("edge") || lowerAnalysis.includes("halo")) {
    findings.push("Edge artifacts or halos detected");
  }
  if (lowerAnalysis.includes("texture") && !isSafe) {
    findings.push("Unusual or inconsistent texture patterns");
  }
  if (lowerAnalysis.includes("perspective")) {
    findings.push("Perspective inconsistencies identified");
  }
  if (lowerAnalysis.includes("metadata") || lowerAnalysis.includes("exif")) {
    findings.push("Metadata shows signs of modification");
  }

  // If no specific findings but score is concerning
  if (findings.length === 0 && riskLevel !== "safe") {
    findings.push("Multiple subtle indicators suggest possible manipulation");
  }
  
  if (findings.length === 0 && isSafe) {
    findings.push("No significant anomalies detected - image appears authentic");
  }

  // Enhanced confidence calculation based on verdict clarity
  let confidence = 0.5;
  
  if (hasAiVerdict || hasAuthenticVerdict || hasManipulatedVerdict) {
    // AI gave explicit verdict - high confidence
    confidence = 0.92;
  } else {
    const totalEvidence = aiScore + editScore + authenticScore;
    
    if (totalEvidence >= 15) confidence = 0.90;
    else if (totalEvidence >= 10) confidence = 0.82;
    else if (totalEvidence >= 6) confidence = 0.72;
    else if (totalEvidence >= 3) confidence = 0.60;
    
    // Boost confidence if there's strong consensus
    if (aiScore >= 8 || authenticScore >= 5) {
      confidence = Math.min(0.90, confidence + 0.15);
    }
  }

  // Detect software from analysis
  let detectedSoftware = extractedMetadata.software || "None detected";
  const softwarePatterns = [
    "photoshop", "gimp", "lightroom", "faceapp", "facetune",
    "editing software", "image editor", "manipulation tool"
  ];
  const foundSoftware = softwarePatterns.filter(sw => lowerAnalysis.includes(sw));
  if (foundSoftware.length > 0 || isEdited) {
    detectedSoftware = foundSoftware.length > 0 
      ? `Possible: ${foundSoftware.join(", ")}`
      : (extractedMetadata.software || "Editing software artifacts detected");
  }

  return {
    safetyScore: Math.round(safetyScore),
    riskLevel,
    isAiGenerated,
    isEdited,
    confidence: Math.round(confidence * 100) / 100,
    findings,
    metadata: {
      software: detectedSoftware,
      camera: extractedMetadata.camera || "Unknown",
      dateCreated: extractedMetadata.dateCreated || "Unknown",
      timeCreated: extractedMetadata.timeCreated || "Unknown",
      dateModified: isEdited ? "Evidence of modification detected" : "No modification detected",
      hasExif: extractedMetadata.hasExif || false,
    },
    detailedAnalysis: analysis,
  };
}
# photo-guard
