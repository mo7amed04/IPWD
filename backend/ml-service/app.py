from flask import Flask, request, jsonify
from flask_cors import CORS
from transformers import AutoTokenizer, AutoModelForSequenceClassification
import torch
import logging

app = Flask(__name__)
CORS(app)

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Global variables for model and tokenizer
model = None
tokenizer = None

def load_model():
    """Load the BERT phishing detection model"""
    global model, tokenizer
    
    try:
        logger.info("Loading BERT phishing detection model...")
        model_name = "ealvaradob/bert-finetuned-phishing"
        
        tokenizer = AutoTokenizer.from_pretrained(model_name)
        model = AutoModelForSequenceClassification.from_pretrained(model_name)
        
        # Set model to evaluation mode
        model.eval()
        
        logger.info("Model loaded successfully!")
        return True
    except Exception as e:
        logger.error(f"Failed to load model: {e}")
        return False

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    if model is None or tokenizer is None:
        return jsonify({
            'status': 'unhealthy',
            'message': 'Model not loaded'
        }), 503
    
    return jsonify({
        'status': 'healthy',
        'message': 'ML service is running'
    }), 200

@app.route('/predict', methods=['POST'])
def predict():
    """Predict if a URL is phishing or legitimate"""
    try:
        # Get URL from request
        data = request.get_json()
        url = data.get('url', '')
        
        if not url:
            return jsonify({
                'error': 'URL is required'
            }), 400
        
        logger.info(f"Analyzing URL: {url}")
        
        # Tokenize the URL
        inputs = tokenizer(
            url,
            return_tensors="pt",
            truncation=True,
            max_length=512,
            padding=True
        )
        
        # Make prediction
        with torch.no_grad():
            outputs = model(**inputs)
            logits = outputs.logits
            probabilities = torch.softmax(logits, dim=1)
            predicted_class = torch.argmax(probabilities, dim=1).item()
            confidence = probabilities[0][predicted_class].item()
        
        # Interpret results
        # Class 0 = Legitimate, Class 1 = Phishing
        is_phishing = predicted_class == 1
        
        # Calculate safety score (0-10 scale where 10=safest, 0=most dangerous)
        # phishing_probability is the risk, so safety = 10 - (risk * 10)
        phishing_prob = float(probabilities[0][1].item())
        safety_score = int((1 - phishing_prob) * 10)  # Invert: high phishing = low safety
        
        result = {
            'url': url,
            'is_phishing': is_phishing,
            'is_legitimate': not is_phishing,
            'confidence': float(confidence),
            'phishing_probability': phishing_prob,
            'legitimate_probability': float(probabilities[0][0].item()),
            'safety_score': safety_score  # NEW: 0-10 scale (10=safest, 0=most dangerous)
        }
        
        logger.info(f"Prediction: {'PHISHING' if is_phishing else 'LEGITIMATE'} (confidence: {confidence:.2%}, safety: {safety_score}/10)")
        
        return jsonify(result), 200
        
    except Exception as e:
        logger.error(f"Prediction error: {e}")
        return jsonify({
            'error': str(e)
        }), 500

@app.route('/batch-predict', methods=['POST'])
def batch_predict():
    """Predict multiple URLs at once"""
    try:
        data = request.get_json()
        urls = data.get('urls', [])
        
        if not urls or not isinstance(urls, list):
            return jsonify({
                'error': 'URLs array is required'
            }), 400
        
        results = []
        
        for url in urls:
            # Tokenize
            inputs = tokenizer(
                url,
                return_tensors="pt",
                truncation=True,
                max_length=512,
                padding=True
            )
            
            # Predict
            with torch.no_grad():
                outputs = model(**inputs)
                logits = outputs.logits
                probabilities = torch.softmax(logits, dim=1)
                predicted_class = torch.argmax(probabilities, dim=1).item()
                confidence = probabilities[0][predicted_class].item()
            
            is_phishing = predicted_class == 1
            
            # Calculate safety score
            phishing_prob = float(probabilities[0][1].item())
            safety_score = int((1 - phishing_prob) * 10)
            
            results.append({
                'url': url,
                'is_phishing': is_phishing,
                'confidence': float(confidence),
                'safety_score': safety_score  # NEW: safety_score instead of risk_score
            })
        
        return jsonify({
            'results': results,
            'total': len(results)
        }), 200
        
    except Exception as e:
        logger.error(f"Batch prediction error: {e}")
        return jsonify({
            'error': str(e)
        }), 500

if __name__ == '__main__':
    # Load model on startup
    if load_model():
        logger.info("Starting ML service on port 5000...")
        app.run(host='0.0.0.0', port=5000, debug=False)
    else:
        logger.error("Failed to start service - model could not be loaded")
        exit(1)