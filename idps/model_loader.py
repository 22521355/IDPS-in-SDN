"""
TensorFlow Model Loader
=======================
Chứa các class helper và function để load model TensorFlow.
"""

import tensorflow as tf
from idps.config import MODEL_PATH

# Tìm DTypePolicy class phù hợp với phiên bản TensorFlow
DTYPE_POLICY_CLASS = None
try:
    from tensorflow.keras.mixed_precision import policy as mp_policy
    DTYPE_POLICY_CLASS = mp_policy.Policy
except (ImportError, AttributeError):
    try:
        from tensorflow.keras import mixed_precision as mp_module
        DTYPE_POLICY_CLASS = getattr(mp_module, 'Policy', None)
    except (ImportError, AttributeError):
        try:
            from tensorflow.keras.mixed_precision import experimental as mp_policy_experimental
            DTYPE_POLICY_CLASS = getattr(mp_policy_experimental, 'Policy', None)
        except (ImportError, AttributeError):
            pass


class StubDTypePolicy:
    """Fallback dtype policy for older TF builds."""
    def __init__(self, name='float32', **kwargs):
        self.name = name
        self._config = {'name': name}
        self._config.update(kwargs)

    def get_config(self):
        return dict(self._config)


class CompatibleInputLayer(tf.keras.layers.InputLayer):
    """InputLayer fallback to accept legacy batch_shape configs."""
    def __init__(self, batch_shape=None, **kwargs):
        if batch_shape is not None and 'batch_input_shape' not in kwargs:
            kwargs['batch_input_shape'] = tuple(batch_shape)
        super().__init__(**kwargs)

    @classmethod
    def from_config(cls, config):
        config = config.copy()
        batch_shape = config.pop('batch_shape', None)
        if batch_shape is not None:
            config['batch_input_shape'] = tuple(batch_shape)
        return super().from_config(config)


def load_model(model_path=None, logger=None):
    """
    Load TensorFlow model với custom objects.
    
    Args:
        model_path: Đường dẫn đến file model (.h5). Mặc định dùng MODEL_PATH từ config.
        logger: Logger instance để ghi log. Nếu None sẽ dùng print.
        
    Returns:
        model: Loaded Keras model hoặc None nếu lỗi.
    """
    if model_path is None:
        model_path = MODEL_PATH
    
    def log_info(msg):
        if logger:
            logger.info(msg)
        else:
            print(msg)
    
    def log_error(msg):
        if logger:
            logger.error(msg)
        else:
            print(f"ERROR: {msg}")
    
    try:
        custom_objects = {'InputLayer': CompatibleInputLayer}
        if DTYPE_POLICY_CLASS:
            custom_objects['DTypePolicy'] = DTYPE_POLICY_CLASS
        else:
            custom_objects['DTypePolicy'] = StubDTypePolicy
        
        model = tf.keras.models.load_model(
            model_path,
            custom_objects=custom_objects,
            compile=False
        )
        log_info("✅ Load mô hình CNN_LSTM thành công!")
        return model
    except Exception as e:
        log_error(f"❌ Không thể load mô hình: {str(e)}")
        return None
